#!/usr/bin/env python3
"""Adopts a realm full of generated secrets and searches everything produced for them.

Usage: python3 examples/adopt-realm/run.py
Needs JDK 21, Maven, OpenSSL, OpenTofu 1.11+ and Docker. Uses no Google account.
"""

import base64
import gzip
import http.server
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

sys.dont_write_bytecode = True
import account  # noqa: E402
from seed import Keycloak, canary, paste, seed  # noqa: E402
from sink import Sink  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CONTRACT = ROOT / "examples" / "keycloak-admin" / "verify.json"
# The owner knows that this long random text is a release number.
DECLARED = 'client spa: attributes["release"]'
CLEAN = re.compile(r"^Plan: (\d+) to import, 0 to add, 0 to change, 0 to destroy", re.M)


def require(condition, message):
    if not condition:
        raise SystemExit("FAILED: " + message)


def encodings(secret):
    """Raw, JSON, URL, hex and base64, the last at all three alignments."""
    raw = secret.encode()
    forms = {
        "raw": {secret},
        "JSON": {json.dumps(secret)[1:-1], json.dumps(secret)[1:-1].replace("&", "\\u0026")},
        "URL": {urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret),
                urllib.parse.quote(secret)},
        "hex": {raw.hex(), raw.hex().upper()},
        "base64": set(),
    }
    for skip in range(3):
        part = raw[skip:]
        part = part[: len(part) // 3 * 3]
        forms["base64"] |= {base64.b64encode(part).decode(), base64.urlsafe_b64encode(part).decode()}
    return {name: {form.encode() for form in values} for name, values in forms.items()}


class Search:
    """Looks for secrets in files, archives and captured text."""

    def __init__(self, found_secrets):
        self.forms = {name: encodings(value) for name, value in found_secrets.items()}

    def text(self, data):
        return {
            (name, kind)
            for name, kinds in self.forms.items()
            for kind, forms in kinds.items()
            if any(form in data for form in forms)
        }

    def data(self, data):
        """An unencrypted plan is a zip file, so look inside archives too."""
        hits = self.text(data)
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for name in archive.namelist():
                    hits |= self.data(archive.read(name))
        elif data[:2] == b"\x1f\x8b":
            hits |= self.data(gzip.decompress(data))
        return hits

    def tree(self, directory):
        """Provider downloads are links into a shared cache and are not followed."""
        hits, count = {}, 0
        for folder, _, files in os.walk(directory):
            for name in files:
                path = pathlib.Path(folder, name)
                if path.is_symlink():
                    continue
                count += 1
                found = self.data(path.read_bytes())
                if found:
                    hits[str(path.relative_to(directory))] = found
        return hits, count


class Arguments(threading.Thread):
    """Collects the command line of every process for as long as the test runs."""

    def __init__(self):
        super().__init__(daemon=True)
        self.seen, self.samples, self.done = set(), 0, threading.Event()

    def run(self):
        while not self.done.is_set():
            listing = subprocess.run(["ps", "-axww", "-o", "command="], capture_output=True).stdout
            self.seen.update(listing.splitlines())
            self.samples += 1
            time.sleep(0.02)


class Failing(http.server.BaseHTTPRequestHandler):
    """Passes requests on to Keycloak. One path fails and quotes secrets in its error."""

    broken, quoted, target = "/identity-provider/", "", ""

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or None
        if self.broken in self.path:
            status, answer = 500, self.quoted.encode()
        else:
            hop = ("connection", "upgrade", "http2-settings")
            headers = {k: v for k, v in self.headers.items() if k.lower() not in hop}
            request = urllib.request.Request(self.target + self.path, body, headers, method=self.command)
            try:
                with urllib.request.urlopen(request, timeout=30) as reply:
                    status, answer = reply.status, reply.read()
            except urllib.error.HTTPError as error:
                status, answer = error.code, error.read()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_POST = handle_any

    def log_message(self, *_):
        pass


class Run:
    def __init__(self, scratch, url):
        self.scratch, self.url, self.outputs = scratch, url, []
        home = scratch / "home"
        home.mkdir()
        # An empty home directory keeps every real login out of reach.
        self.environment = {
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "CLOUDSDK_CONFIG": str(home / "gcloud"),
            "TMPDIR": str(scratch),
            "STATE_PASSPHRASE": secrets.token_urlsafe(32),
            **{k: os.environ[k] for k in ("JAVA_HOME", "DOCKER_HOST") if k in os.environ},
        }

    def tool(self, *arguments, wanted=0, program=ROOT / "lab", cwd=None, **environment):
        done = subprocess.run(
            [str(program), *map(str, arguments)], cwd=cwd or self.scratch, capture_output=True,
            text=True, env={**self.environment, **environment}, timeout=600,
        )
        text = done.stdout + done.stderr
        self.outputs.append(text)
        if wanted is not None and done.returncode != wanted:
            sys.stdout.flush()
            sys.stderr.write(text[-3000:])
            raise SystemExit(f"FAILED: exit {done.returncode} instead of {wanted}: {arguments[:2]}")
        return text

    def config(self, name, client="inspector", secret="INSPECTOR_SECRET", url=None, state=None, declared=DECLARED):
        path = self.scratch / f"{name}.json"
        manager = {"grant": "client_credentials", "client": "overpowered",
                   "secret": {"env": "OVERPOWERED_SECRET"}, "scope": "kc-admin-api"}
        path.write_text(json.dumps({
            "keycloak": url or self.url, "realm": "acme", "keycloakVersion": "26.8.4",
            "credential": {"grant": "client_credentials", "client": client,
                           "secret": {"env": secret}, "scope": "kc-admin-api"},
            "applyCredential": manager, "notSecret": [declared],
            "state": state or {"local": {"passphrase": {"env": "STATE_PASSPHRASE"}}},
        }, indent=2))
        return path

    def adopt(self, name, wanted=0, **options):
        out = self.scratch / name
        text = self.tool("adopt", "--config", self.config(name, **options), "--out", out, wanted=wanted)
        if wanted == 0:
            require(CLEAN.search(text), "the adoption plan is not imports only")
        else:
            require(not out.exists(), "a failed run left a project behind")
        require(not list(self.scratch.glob(".adopt-*")), "a working directory was left behind")
        return out, text

    def state(self, directory, *arguments):
        """Decrypts state or plan in memory, the way an authorised person would."""
        variables = {"TF_VAR_state_passphrase": self.environment["STATE_PASSPHRASE"]}
        return subprocess.run(
            ["tofu", *(arguments or ("state", "pull"))], cwd=directory, check=True, capture_output=True,
            env={**self.environment, **variables},
        ).stdout


def snapshot(kc):
    """The realm as its administrator sees it, without users."""
    acme = kc.get("/acme")
    parts = {"realm": acme}
    for path in ("clients", "client-scopes", "roles?briefRepresentation=false", "components",
                 "groups?briefRepresentation=false&populateHierarchy=true", "events/config",
                 "identity-provider/instances", "authentication/flows", "organizations?briefRepresentation=false",
                 "authentication/required-actions", "default-groups"):
        parts[path] = kc.get("/acme/" + path)
    for broker in parts["identity-provider/instances"]:
        path = f"identity-provider/instances/{broker['alias']}/mappers"
        parts[path] = kc.get("/acme/" + path)
    for flow in parts["authentication/flows"]:
        steps = kc.get("/acme/authentication/flows/" + urllib.parse.quote(flow["alias"]) + "/executions")
        for step in steps:
            if step.get("authenticationConfig"):
                path = "authentication/config/" + step["authenticationConfig"]
                parts[path] = kc.get("/acme/" + path)
    parts["texts"] = {locale: kc.get("/acme/localization/" + locale) for locale in ("de", "en")}
    for client in parts["clients"]:
        path = f"clients/{client['id']}/scope-mappings"
        parts[path] = kc.get("/acme/" + path)
        if client.get("serviceAccountsEnabled"):
            user = kc.get(f"/acme/clients/{client['id']}/service-account-user")["id"]
            parts[f"{path} account"] = kc.get(f"/acme/users/{user}/role-mappings")

    def ordered(node):
        if isinstance(node, dict):
            return {key: ordered(node[key]) for key in sorted(node)}
        if isinstance(node, list):
            return sorted((ordered(each) for each in node), key=json.dumps)
        return node

    return ordered(parts)


def losses(before, after, path=""):
    """Settings that are gone or different. Switched off and absent mean the same."""
    if isinstance(before, dict) and isinstance(after, dict):
        return [loss for key in before for loss in losses(before[key], after.get(key), f"{path}/{key}")]
    if isinstance(before, list) and before and isinstance(before[0], dict):
        def key(node):
            return node.get("id") or node.get("internalId") or node.get("alias") or json.dumps(node)
        there = {key(node): node for node in after or []}
        return [loss for node in before for loss in losses(node, there.get(key(node)), f"{path}/{key(node)}")]
    off = (None, "", [], {}, False, "false", 0, "0")
    return [] if before == after or before in off and after in off else [path]


def free_text(run, kc, project, text, plain, declared):
    """Secrets under harmless names stay out and get reported. Look-alikes go into the code."""
    search = Search(text)
    seen = {hit[0] for hit in search.text(json.dumps(snapshot(kc)).encode())}
    require(seen == set(text), f"Keycloak does not hold {set(text) - seen}")
    code = "".join(path.read_text() for path in project.glob("*.tf"))
    for name, value in {**plain, "declared": declared}.items():
        require(json.dumps(value, ensure_ascii=False)[1:-1] in code, f"{name} is no secret but missing")
    report = (project / "REPORT.md").read_text()
    places = {
        "realm attribute": 'realm: attributes["reporting"]', "realm title": "realm: display_name_html",
        "client link": "client portal: base_url", "client description": "client portal: description",
        "client attribute": 'client portal: attributes["legacy"]',
        "client scope description": "client scope orders: description",
        "role attribute": 'role clerk: attributes["upload"]', "role description": "role clerk: description",
        "group attribute": 'group /staff: attributes["chat"]', "group name": "its name looks like a secret",
        "organization attribute": 'organization southwind: attributes["import"]',
        "claim mapper": 'mapper partner-access of client portal: config["claim.value"]',
        "partner mapper": 'mapper contract of identity provider partner: config["attribute.value"]',
        "directory mapper": 'mapper contract of user federation directory: config["attribute.value"]',
        "flow setting": 'config["defaultProvider"]', "partner address": "identity provider partner: authorization_url",
        "text name": "texts in de: texts (in the name of an entry)",
        "login text": 'texts in en: texts["partnerHint"]',
    }
    held = {hit[0] for hit in search.text(run.state(project))}
    print("| Pasted secret | Where the report names it | Decrypted state |\n|---|---|---|")
    for name in text:
        line = next((line for line in report.splitlines() if places[name] in line), None)
        require(line, f"{name} is not reported")
        dropped = report.index(line) < report.index("\n## Looks like a secret")
        print(f"| {name} | `{places[name]}` | {'present' if name in held else 'absent'} |")
        require(("in the encrypted state only" in line) == (name in held), f"{name}: the report is wrong")
        require(not (dropped and name in held), f"{name}: left out but in the state")
    for wrong in ("*", "client spa", "client spa: *", declared, "client spa: " + declared):
        config = run.config("wrong", declared=wrong)
        output = run.tool("adopt", "--config", config, "--out", run.scratch / "wrong", wanted=2)
        require(declared not in output, "a refused exception was repeated")
        config.unlink()


def accounted(run, kc, project):
    """Everything Keycloak returns is in the code or in the report."""
    lost, count = account.missing(kc, project)
    require(not lost, f"settings in neither code nor report: {lost}")
    print(f"\nEach of the {count} settings Keycloak returns for the adopted objects is in the code "
          "or named in the report.")
    # The same check has to notice a line taken out of either, and a setting nobody mentions.
    copy = run.scratch / "less"
    for name, line in (("REPORT.md", r"(?m)^- client legacy-saml: .*webOrigins.*\n"),
                       ("realm.tf", r'(?m)^ +"support.tenant" += .*\n'),
                       ("clients.tf", r'(?m)^ +"help" += .*\n'),
                       ("identity.tf", r'(?m)^ +"attribute.value" += .*\n')):
        shutil.copytree(project, copy, ignore=shutil.ignore_patterns(".terraform", "*.tfstate*"))
        text = (copy / name).read_text()
        less = re.sub(line, "", text)
        require(less != text, f"{name} has no such line")
        (copy / name).write_text(less)
        report = (copy / "REPORT.md").read_text()
        for setting in ('attributes["support.tenant"]', 'attributes["help"]', 'config["attribute.value"]'):
            report = report.replace(setting, "")
        (copy / "REPORT.md").write_text(report)
        require(account.missing(kc, copy)[0], f"the check did not notice the change in {name}")
        shutil.rmtree(copy)
    spa = kc.get("/acme/clients?clientId=spa")[0]
    changed = json.loads(json.dumps(spa))
    changed["attributes"]["color"] = "turquoise"
    kc.call("PUT", f"/acme/clients/{spa['id']}", changed)
    require(account.missing(kc, project)[0] == ['client spa: attributes["color"]'], "a new setting was missed")
    changed["attributes"]["color"] = ""
    kc.call("PUT", f"/acme/clients/{spa['id']}", changed)


def refusals(run, project):
    """Everything that would weaken the encryption stops before OpenTofu runs."""
    encryption = project / "encryption.tf"
    original = encryption.read_text()

    def altered(title, text):
        encryption.unlink() if text is None else encryption.write_text(text)
        require("altered" in run.tool("tofu", project, "plan", wanted=2), title)
        encryption.write_text(original)

    altered("enforcement off", original.replace("enforced = true", "enforced = false", 1))
    altered("fallback added", original.replace(
        "    state {", "    state {\n      fallback {}", 1))
    altered("encryption file removed", None)
    for name, text in {
        "encryption.tofu": "terraform {}\n",
        "x_override.tf": "terraform {}\n",
        "extra.tf": 'terraform {\n  encryption {}\n}\n',
        "other.tf": 'terraform {\n  backend "http" {}\n}\n',
        "terraform.tfvars": 'state_passphrase = "guessed-by-someone"\n',
    }.items():
        (project / name).write_text(text)
        run.tool("tofu", project, "plan", wanted=2)
        (project / name).unlink()
    run.tool("tofu", project, "plan", wanted=2, TF_ENCRYPTION="state {}")
    run.tool("tofu", project, "plan", wanted=2, TF_CLI_ARGS_plan="-lock=false")

    for version in ("Terraform v1.17.3", "OpenTofu v1.10.6"):
        folder = run.scratch / version.replace(" ", "-")
        folder.mkdir()
        fake = folder / "tofu"
        fake.write_text(f"#!/bin/sh\necho '{version}'\n")
        fake.chmod(0o755)
        path = f"{folder}{os.pathsep}{run.environment['PATH']}"
        run.tool("tofu", project, "plan", wanted=2, PATH=path)
        run.tool("adopt", "--config", run.config("fake"), "--out", run.scratch / "none", wanted=2, PATH=path)


def wrong_keys(run, project):
    text = run.tool("tofu", project, "plan", wanted=4, STATE_PASSPHRASE="a-wrong-passphrase-of-some-length")
    require("decryption failed" in text, "the wrong key was not the reason")
    run.tool("tofu", project, "plan", wanted=4, STATE_PASSPHRASE="")
    # The same through OpenTofu itself, so the refusal is not just ours.
    run.tool("state", "pull", program="tofu", cwd=project, wanted=1,
             TF_VAR_state_passphrase="a-wrong-passphrase-of-some-length")


def google(run):
    """The Google form as far as it goes without an account."""
    state = {"gcp": {"project": "example-project", "location": "europe-west3",
                     "bucket": "example-project-state", "keyRing": "tofu", "key": "state",
                     "prefix": "keycloak/acme", "people": ["ada@example.test"]}}
    project, _ = run.adopt("google", state=state)
    text = (project / "encryption.tf").read_text()
    require('key_provider "gcp_kms"' in text and 'backend "gcs"' in text, "no Google encryption")
    require(text.count("enforced = true") == 2 and "fallback {" not in text, "encryption is optional")
    cache = {"TF_PLUGIN_CACHE_DIR": str(ROOT / "target" / "tofu")}
    for folder in (project, project / "bootstrap"):
        run.tool("init", "-backend=false", "-input=false", program="tofu", cwd=folder, **cache)
        run.tool("validate", program="tofu", cwd=folder, **cache)
        run.tool("fmt", "-check", program="tofu", cwd=folder)

    def gcloud(name, script):
        folder = run.scratch / name
        folder.mkdir()
        (folder / "gcloud").write_text("#!/bin/sh\n" + script)
        (folder / "gcloud").chmod(0o755)
        return {"PATH": f"{folder}{os.pathsep}{run.environment['PATH']}"}

    text = run.tool("tofu", project, "plan", wanted=2, **gcloud("logged-out", "exit 0\n"))
    require("gcloud auth login" in text, "no hint how to log in")
    robot = gcloud("robot", "echo robot@example.iam.gserviceaccount.com\n")
    require("service account" in run.tool("tofu", project, "plan", wanted=2, **robot), "robot")
    run.tool("tofu", project, "plan", wanted=2, GOOGLE_APPLICATION_CREDENTIALS="/key.json")
    # A token that Google does not accept must end the run with nothing written.
    token = canary("google-token")
    stranger = gcloud("stranger", f"[ $2 = list ] && echo ada@example.test || echo '{token}'\n")
    run.tool("tofu", project, "plan", wanted=4, **stranger)
    require(not list(project.glob("*.tfstate*")) and not list(project.glob("*.tfplan")), "leftovers")
    (run.scratch / "stranger" / "gcloud").unlink()
    return token


def failures(run, kc, secret):
    """Failed and interrupted runs leave no project, no working directory and no secret."""
    run.adopt("bad-credential", wanted=4, secret="WRONG_SECRET")
    Failing.target, Failing.quoted = run.url, json.dumps({"error": list(secret.values())})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Failing)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _, text = run.adopt("server-error", wanted=4, url=f"http://127.0.0.1:{server.server_port}")
    require("HTTP 500" in text, "the server error was not reported: " + text)
    server.shutdown()

    for name, marker, stop in (("early", "Reading realm", signal.SIGINT),
                               ("late", "Plan 2", signal.SIGTERM)):
        config, out = run.config(name), run.scratch / name
        process = subprocess.Popen(
            [ROOT / "lab", "adopt", "--config", config, "--out", out], cwd=run.scratch, text=True,
            env=run.environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        text = ""
        for line in process.stdout:
            text += line
            if marker in line:
                time.sleep(0.2)
                process.send_signal(stop)
        require(process.wait(60) not in (0, 1, 2, 4), f"{name}: the signal came too late")
        run.outputs.append(text)
        require(not out.exists() and not list(run.scratch.glob(".adopt-*")), f"{name}: leftovers")


def unencrypted(run, kc, project, secret):
    """The same project with its encryption taken out. The search has to find secrets here."""
    plain = run.scratch / "negative-control"
    shutil.copytree(project, plain, ignore=shutil.ignore_patterns(
        "*.tfstate*", "*.tfplan", ".terraform"))
    (plain / "encryption.tf").write_text('terraform {\n  backend "local" {}\n}\n')
    form = {"grant_type": "client_credentials", "client_id": "overpowered", "scope": "kc-admin-api",
            "client_secret": secret["overpowered"]}
    url = run.url + "/realms/acme/protocol/openid-connect/token"
    with urllib.request.urlopen(url, urllib.parse.urlencode(form).encode()) as reply:
        token = json.load(reply)["access_token"]
    more = {"TF_PLUGIN_CACHE_DIR": str(ROOT / "target" / "tofu"), "KEYCLOAK_ACCESS_TOKEN": token}
    for arguments in (["init"], ["plan", "-out=plain.tfplan"], ["apply", "plain.tfplan"]):
        run.tool(*arguments, program="tofu", cwd=plain, **more)
    return plain


def drift(run, kc, project):
    portal = kc.get("/acme/clients?clientId=portal")[0]
    path = f"/acme/clients/{portal['id']}"
    kc.call("PUT", path, {**portal, "alwaysDisplayInConsole": True, "redirectUris": [
        "https://portal.example.test/*", "https://evil.example.test/*"]})
    text = run.tool("tofu", project, "plan", wanted=1)
    # The second one is at its default and therefore only named in the report, not in the code.
    for name in ("valid_redirect_uris", "always_display_in_console"):
        require(re.search(rf"keycloak_openid_client.portal: .*{name}", text), f"drift of {name} was not named")
    require("0 to add, 1 to change" in text, "drift was not counted")
    run.tool("tofu", project, "apply", wanted=2)
    kc.call("PUT", path, portal)
    run.tool("tofu", project, "plan")
    lines = [line for line in text.splitlines() if "portal" in line or line.startswith("Plan")]
    # OpenTofu ignores this one, because an update could erase settings.
    partner = kc.get("/acme/identity-provider/instances/partner")
    kc.call("PUT", "/acme/identity-provider/instances/partner", {**partner, "displayName": "Someone else"})
    text = run.tool("tofu", project, "plan", wanted=1)
    require("OpenTofu keycloak_oidc_identity_provider.partner: display_name" in text, "drift was hidden")
    kc.call("PUT", "/acme/identity-provider/instances/partner", partner)
    run.tool("tofu", project, "plan")
    return lines + [line for line in text.splitlines() if "partner" in line]


def manage(run, kc, sink, project, secret, text):
    """Life after adoption: change settings, then replace secrets without storing them."""

    def edit(kind, label, old, new):
        path = next(p for p in project.glob("*.tf") if f'resource "{kind}" "{label}"' in p.read_text())
        text = path.read_text()
        start = text.index(f'resource "{kind}" "{label}"')
        end = text.index("\n}\n", start)
        block = text[start:end]
        require(re.search(old, block), f"{label} has no {old}")
        path.write_text(text[:start] + re.sub(old, lambda _: new, block, count=1) + text[end:])

    def stored():
        portal = kc.get("/acme/clients?clientId=portal")[0]
        return {**sink.used(kc), "portal": portal["secret"].encode()}

    def holds(values, kinds, what):
        for place, kind in kinds.items():
            require(secret[kind].encode() in values.get(place, b""), f"{kind}: {what}")

    places = {"smtp": "smtp", "ldap": "ldap", "http": "oidc-idp", "portal": "portal"}
    holds(stored(), places, "adoption damaged the stored secret")

    def untouched(before, what, *expected):
        """The admin sees the intended changes and no other loss, and every pasted secret is there."""
        now = snapshot(kc)
        rest = [loss for loss in losses(before, now) if not any(part in loss for part in expected)]
        require(not rest, f"{what} changed {rest}")
        held = {hit[0] for hit in Search(text).text(json.dumps(now).encode())}
        require(held == set(text), f"{what} erased {set(text) - held}")

    # An unrelated change to objects with a secret that is not in the code.
    before = snapshot(kc)
    edit("keycloak_openid_client", "portal", r"\n  name +=.*", '\n  name = "Portal"')
    edit("keycloak_openid_client_scope", "orders", r"\n  name ", "\n  gui_order = 7\n  name ")
    edit("keycloak_role", "clerk", r"openid profile email", "openid email")
    edit("keycloak_group", "staff", r"corporate_identity_theme", "plain_theme")
    edit("keycloak_realm_localization", "en", r"takes 5 minutes", "takes 9 minutes")
    shown = run.tool("tofu", project, "plan", wanted=1)
    require("0 to add, 5 to change, 0 to destroy" in shown, "unexpected plan: " + shown)
    run.tool("tofu", project, "apply", "--allow-changes")
    run.tool("tofu", project, "plan")
    untouched(before, "an unrelated change", "/name", "gui.order", "/scopes", "/theme", "/welcome")
    print("Changed one setting of a client, client scope, role, group and login text that each hold a "
          "pasted secret. Keycloak still has every secret.")

    # Objects that an update could damage. First edits that must not get through, nor seem to.
    before = snapshot(kc)
    mapper = "keycloak_custom_identity_provider_mapper"
    edit("keycloak_realm", "realm", r"display_name +=.*", 'display_name = "Too early"')
    edit(mapper, "partner_site", r"name +=.*", 'name = "Too early"')
    for step in (["plan"], ["apply", "--allow-changes"]):
        shown = run.tool("tofu", project, *step)
        line = next((line for line in shown.splitlines() if "protected objects ignore edits" in line), "")
        require("keycloak_realm.realm" in line and mapper + ".partner_site" in line, "ignored edits were not named")
        require("Too early" not in shown, "a value was printed")
    require(snapshot(kc) == before, "an edit of a protected object got through")
    print(line)
    edit("keycloak_realm", "realm", r"display_name +=.*", 'display_name = "Acme"')
    edit(mapper, "partner_site", r"name +=.*", 'name = "site"')
    before = snapshot(kc)
    given = {"reporting": "realm attribute", "contract": "partner mapper"}
    for name, kind in given.items():
        run.environment["TF_VAR_" + name] = text[kind]
    (project / "given.tf").write_text("".join(
        f'variable "{name}" {{\n  type      = string\n  sensitive = true\n}}\n' for name in given))
    edit("keycloak_realm", "realm", r'"support.tenant"', '"reporting" = var.reporting\n    "support.tenant"')
    edit("keycloak_custom_identity_provider_mapper", "partner_contract", r'"syncMode"',
         '"attribute.value" = var.contract\n    "syncMode"')
    protected = r"  # To take it over, (.*)\.\n  lifecycle \{\n    ignore_changes = all\n  \}\n"

    def follow(advice):
        rest = re.search(r"\[.*\]", advice[1])
        return f"  lifecycle {{\n    ignore_changes = {rest[0]}\n  }}\n" if rest else ""

    count = 0
    for path in project.glob("*.tf"):
        taken, number = re.subn(protected, follow, path.read_text())
        path.write_text(taken)
        count += number
    require(count >= 6, f"only {count} objects were protected")
    shown = run.tool("tofu", project, "plan", wanted=1)
    require("0 to add" in shown and "0 to destroy, 0 to replace" in shown, "unexpected plan: " + shown)
    run.tool("tofu", project, "apply", "--allow-changes")
    shown = run.tool("tofu", project, "plan")
    require("protected" not in shown, "objects are still called protected")
    untouched(before, "taking objects over")
    holds(stored(), places, "taking over damaged the stored secret")
    print(f"Took over {count} objects that adoption had protected, as their comments say. Nothing was lost.")

    before = snapshot(kc)
    edit("keycloak_realm", "realm", r"display_name +=.*", 'display_name = "Acme Ltd"')
    edit("keycloak_ldap_user_federation", "directory", r"pagination +=.*", "pagination = true")
    edit("keycloak_oidc_identity_provider", "partner", r"store_token +=.*", "store_token = true")
    edit("keycloak_custom_identity_provider_mapper", "partner_site", r'"north"', '"south"')
    shown = run.tool("tofu", project, "plan", wanted=1)
    require("0 to add, 4 to change, 0 to destroy" in shown, "unexpected plan: " + shown)
    run.tool("tofu", project, "apply", "--allow-changes")
    run.tool("tofu", project, "plan")
    require(kc.get("/acme")["displayName"] == "Acme Ltd", "the change did not arrive")
    holds(stored(), places, "an unrelated change damaged the stored secret")
    untouched(before, "a change after taking over", "/displayName", "/pagination", "/storeToken",
              "/attribute.value")
    print("Changed one setting of the realm, directory, partner and a mapper of partner. "
          "Keycloak still uses the stored secrets.")

    for kind in places.values():
        secret[kind + "-old"], secret[kind] = secret[kind], canary("new-" + kind)
        name = "TF_VAR_" + kind.replace("-", "_")
        run.environment[name] = secret[kind]
    (project / "secrets.tf").write_text("".join(
        f'variable "{kind.replace("-", "_")}" {{\n  type      = string\n  ephemeral = true\n}}\n'
        for kind in places.values()))
    edit("keycloak_realm", "realm", r"password +=.*", 'password_wo = var.smtp\npassword_wo_version = "1"')
    edit("keycloak_ldap_user_federation", "directory", r"bind_credential +=.*",
         'bind_credential_wo = var.ldap\nbind_credential_wo_version = "1"')
    edit("keycloak_oidc_identity_provider", "partner", r"client_secret +=.*",
         'client_secret_wo = var.oidc_idp\nclient_secret_wo_version = "1"')
    edit("keycloak_openid_client", "portal", r"\n  client_id ",
         '\n  client_secret_wo = var.portal\n  client_secret_wo_version = "1"\n  client_id ')
    run.tool("tofu", project, "plan", wanted=1)
    shown = run.state(project, "show", "-json", "adoption.tfplan")
    require(b"client_secret_wo_version" in shown, "the plan cannot be read")
    require(not Search(secret).text(shown), "a secret reached the plan")
    run.tool("tofu", project, "apply", "--allow-changes")
    run.tool("tofu", project, "plan")
    holds(stored(), places, "the new secret did not arrive")
    require(not Search(secret).text(run.state(project)), "a secret reached the state")
    print("Replaced four secrets through write-only arguments. Keycloak uses the new ones, and "
          "none of these secrets is in the decrypted plan or state.")


def main():
    for program in ("tofu", "docker", "openssl", "mvn"):
        require(shutil.which(program), program + " was not found in PATH")
    if not (ROOT / "target" / "dependency").is_dir():
        subprocess.run(["mvn", "-q", "-B", "-ntp", "-DskipTests", "package"], cwd=ROOT, check=True)
    name = "rr-adopt-" + secrets.token_hex(6)
    root_password = secrets.token_hex(24)
    docker = {**os.environ, "ROOT_PASSWORD": root_password}

    def compose(*arguments):
        command = ["docker", "compose", "-p", name, *arguments]
        return subprocess.run(command, cwd=HERE, env=docker, capture_output=True, text=True)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(prefix="adopt-") as folder:
        try:
            up = compose("up", "-d", "--quiet-pull")
            require(up.returncode == 0, "docker compose: " + up.stderr[-500:])
            url = "http://" + compose("port", "keycloak", "8080").stdout.strip()
            kc = Keycloak(url, root_password)
            kc.wait()
            prove(pathlib.Path(folder).resolve(), kc, url, Sink())
        finally:
            if compose("down", "-v", "-t", "3").returncode:
                print(f"Remove project {name} by hand", file=sys.stderr)


def prove(scratch, kc, url, sink):
    secret = seed(kc, sink)
    text_secrets, look_alikes, declared = paste(kc)
    arguments = Arguments()
    arguments.start()
    run = Run(scratch, url)
    run.environment.update({
        "KEYCLOAK_URL": url, "INSPECTOR_SECRET": secret["inspector"],
        "OVERPOWERED_SECRET": secret["overpowered"], "HELPDESK_SECRET": secret["helpdesk"],
        "ONBOARDING_SECRET": secret["onboarding"], "DEPLOY_SECRET": secret["deploy-bot"],
        "WRONG_SECRET": canary("wrong"),
    })
    contract = ["verify", "--config", CONTRACT, "--allow-state-changes", url.removeprefix("http://")]
    contract_before = run.tool(*contract)
    before = snapshot(kc)

    print("## Adopt with a read-only credential\n")
    project, text = run.adopt("project")
    print(text.replace(str(scratch) + "/", ""))
    require("Warning" not in text, "a read-only credential caused a warning")
    report = (project / "REPORT.md").read_text()
    for changed in ("client account-console →", "client scope phone →"):
        require(changed in report, changed + " was changed by its owner and must be adopted")
    for built_in in ("client admin-cli", "client realm-management", "client scope email"):
        require(built_in + " →" not in report, built_in + " is built in and unchanged")
    require("workflows" in report and "users" in report, "gaps are not named")

    print("## Plan, apply, plan\n")
    for step in ("plan", "apply", "plan"):
        text = run.tool("tofu", project, step)
        print(text.strip())
    require("Plan: 0 to import, 0 to add, 0 to change" in text, "the realm is not fully adopted")

    print("\n## The same with a credential that may change everything\n")
    wide, text = run.adopt("wide", client="overpowered", secret="OVERPOWERED_SECRET")
    require("realm-admin" in text, "no warning about the wider credential")
    print(next(line for line in text.splitlines() if "Warning" in line))
    run.tool("tofu", wide, "plan")
    run.tool("tofu", wide, "apply")

    require(snapshot(kc) == before, "adoption changed the realm")
    require(run.tool(*contract) == contract_before, "a permission changed")
    passed = [line for line in contract_before.splitlines() if "pass" in line.lower()]
    print("\nThe admin view of the realm is identical before and after both adoptions.")
    print("The access contract gives the same answers:", passed[-1].strip() if passed else "")

    print("\n## Drift\n")
    print("\n".join(drift(run, kc, project)))
    wrong_keys(run, project)
    refusals(run, project)
    token = google(run)
    failures(run, kc, {**secret, **text_secrets})

    print("\n## Secrets in the decrypted state\n")
    print("| Secret | read-only credential | with realm-admin |\n|---|---|---|")
    states = [Search(secret).text(run.state(each)) for each in (project, wide)]
    for kind in secret:
        cells = ["present" if kind in {hit[0] for hit in state} else "absent" for state in states]
        print(f"| {kind} | {cells[0]} | {cells[1]} |")
    require(not states[0], "a read-only credential put a secret into the state")

    print("\n## Secrets under harmless names\n")
    free_text(run, kc, project, text_secrets, look_alikes, declared)
    accounted(run, kc, project)

    print("\n## Manage it\n")
    manage(run, kc, sink, project, secret, text_secrets)

    search = Search({**secret, **text_secrets, "wrong": run.environment["WRONG_SECRET"], "google-token": token,
                     "root-password": kc.password, "passphrase": run.environment["STATE_PASSPHRASE"]})
    print("\n## Search\n")
    hits, files = search.tree(scratch)
    require(not hits, f"secrets in files: {hits}")
    printed = search.text("\n".join(run.outputs).encode())
    require(not printed, f"secrets in output: {printed}")
    # A process with a known argument shows that the sampler would notice one.
    marker = canary("argument")
    subprocess.run([sys.executable, "-c", "import time; time.sleep(1)", marker], check=True)
    arguments.done.set()
    arguments.join()
    listing = b"\n".join(arguments.seen)
    require(marker.encode() in listing, "the argument sampler sees nothing")
    require(not search.text(listing), "secrets in process arguments")
    print(f"0 hits for {len(search.forms)} secrets in 5 encodings: {files} files, "
          f"{len(run.outputs)} command outputs, {arguments.samples} process listings")

    plain = unencrypted(run, kc, wide, secret)
    hits, _ = search.tree(plain)
    found = {path: sorted({hit[0] for hit in each}) for path, each in hits.items()}
    print("Without encryption the same search finds:")
    for path, names in sorted(found.items()):
        print(f"  {path}: {', '.join(names)}")
    require({"plain.tfplan", "terraform.tfstate"} <= set(found), "the search proves nothing")
    for kind in ("raw", "JSON", "URL", "hex", "base64"):
        sample = b"x" + next(iter(search.forms["portal"][kind])) + b"y"
        require(("portal", kind) in search.data(gzip.compress(sample)), f"{kind} is not detected")
    print("\nEvery step gave the required result.")


if __name__ == "__main__":
    main()

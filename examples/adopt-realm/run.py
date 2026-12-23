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
from seed import Keycloak, canary, seed  # noqa: E402
from sink import Sink  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CONTRACT = ROOT / "examples" / "keycloak-admin" / "verify.json"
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
            sys.stderr.write(text[-3000:])
            raise SystemExit(f"FAILED: exit {done.returncode} instead of {wanted}: {arguments[:2]}")
        return text

    def config(self, name, client="inspector", secret="INSPECTOR_SECRET", url=None, state=None):
        path = self.scratch / f"{name}.json"
        manager = {"grant": "client_credentials", "client": "overpowered",
                   "secret": {"env": "OVERPOWERED_SECRET"}, "scope": "kc-admin-api"}
        path.write_text(json.dumps({
            "keycloak": url or self.url, "realm": "acme", "keycloakVersion": "26.8.4",
            "credential": {"grant": "client_credentials", "client": client,
                           "secret": {"env": secret}, "scope": "kc-admin-api"},
            "applyCredential": manager,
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
                 "identity-provider/instances", "authentication/flows", "organizations",
                 "authentication/required-actions", "default-groups"):
        parts[path] = kc.get("/acme/" + path)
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
    kc.call("PUT", path, {**portal, "redirectUris": ["https://portal.example.test/*", "https://evil.example.test/*"]})
    text = run.tool("tofu", project, "plan", wanted=1)
    require("keycloak_openid_client.portal: valid_redirect_uris" in text, "drift was not named")
    require("0 to add, 1 to change" in text, "drift was not counted")
    run.tool("tofu", project, "apply", wanted=2)
    kc.call("PUT", path, portal)
    run.tool("tofu", project, "plan")
    return [line for line in text.splitlines() if "portal" in line or line.startswith("Plan")]


def manage(run, kc, sink, project, secret):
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

    edit("keycloak_realm", "realm", r"\n  realm ", '\n  display_name = "Acme Ltd"\n  realm ')
    edit("keycloak_ldap_user_federation", "directory", r"pagination +=.*", "pagination = true")
    edit("keycloak_oidc_identity_provider", "partner", r"store_token +=.*", "store_token = true")
    edit("keycloak_openid_client", "portal", r"\n  client_id ", '\n  name = "Portal"\n  client_id ')
    text = run.tool("tofu", project, "plan", wanted=1)
    require("0 to add, 4 to change, 0 to destroy" in text, "unexpected plan: " + text)
    run.tool("tofu", project, "apply", "--allow-changes")
    run.tool("tofu", project, "plan")
    require(kc.get("/acme")["displayName"] == "Acme Ltd", "the change did not arrive")
    holds(stored(), places, "an unrelated change damaged the stored secret")
    print("Changed one setting of the realm, directory, partner and portal. "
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
    print("Replaced four secrets through write-only arguments. Keycloak uses the new ones, and the "
          "decrypted plan and state hold no secret at all.")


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
    failures(run, kc, secret)

    print("\n## Secrets in the decrypted state\n")
    print("| Secret | read-only credential | with realm-admin |\n|---|---|---|")
    states = [Search(secret).text(run.state(each)) for each in (project, wide)]
    for kind in secret:
        cells = ["present" if kind in {hit[0] for hit in state} else "absent" for state in states]
        print(f"| {kind} | {cells[0]} | {cells[1]} |")
    require(not states[0], "a read-only credential put a secret into the state")

    print("\n## Manage it\n")
    manage(run, kc, sink, project, secret)

    search = Search({**secret, "wrong": run.environment["WRONG_SECRET"], "google-token": token,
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

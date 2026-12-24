"""Checks that no setting gets lost silently: everything Keycloak returns has to be in the generated
code or named in REPORT.md. Knows nothing about how the tool decides."""

import json
import re

# Ids, positions and contained or assigned objects, which the plan covers one by one.
STRUCTURE = {
    "id", "internalId", "containerId", "parentId", "access", "path", "subGroups", "subGroupCount",
    "protocolMappers", "defaultClientScopes", "optionalClientScopes", "defaultGroups", "defaultRole",
    "clientPolicies", "clientProfiles", "composite", "composites", "clientRole", "identityProviderAlias",
    "authenticationExecutions", "topLevel", "builtIn", "realmRoles", "clientRoles",
}
# One setting of Keycloak that the provider spells as another, by meaning rather than by name.
SPELLING = {
    "publicClient": "accesstype", "bearerOnly": "accesstype", "authType": "binddn",
    "dpop.bound.access.tokens": "requiredpopboundtokens", "saml.encrypt": "encryptassertions",
    "client_credentials.use_refresh_token": "userefreshtokensclientcredentials",
    "backchannel.logout.revoke.offline.tokens": "backchannellogoutrevokeofflinesessions",
    "saml.assertion.signature": "signassertions", "saml.server.signature": "signdocuments",
    "saml.client.signature": "clientsignaturerequired", "saml.authnstatement": "includeauthnstatement",
    "saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer": "signaturekeyname",
    "internationalizationEnabled": "internationalization",
    "adminUrl": "mastersamlprocessingurl", "user": "smtpserverauthusername",
    "saml_assertion_consumer_url_post": "assertionconsumerposturl",
    "saml_assertion_consumer_url_redirect": "assertionconsumerredirecturl",
    "offlineAccess": "requestrefreshtoken", "userIp": "useuseripparam",
    "webAuthnPolicyRpEntityName": "webauthnpolicyrelyingpartyentityname",
    "webAuthnPolicyPasswordlessRpEntityName": "webauthnpasswordlesspolicyrelyingpartyentityname",
    "webAuthnPolicyRpId": "webauthnpolicyrelyingpartyid", "nameIDPolicyFormat": "nameidpolicyformat",
    "webAuthnPolicyPasswordlessRpId": "webauthnpasswordlesspolicyrelyingpartyid",
    "saml_signature_canonicalization_method": "canonicalizationmethod",
}


def plain(name):
    return re.sub(r"[^a-z0-9]", "", name.lower()).replace("policypasswordless", "passwordlesspolicy")


def alike(wanted, given):
    """The same name, or one inside the other with little around it."""
    short, long = sorted((wanted, given), key=len)
    return short == long or (len(short) >= 6 and short in long and len(short) >= 0.7 * len(long))


def quoted(text):
    """The text as HCL writes it. The provider spells some fixed values in capitals."""
    return json.dumps(text.lower(), ensure_ascii=False).replace("${", "$${").replace("%{", "%%{")


def parts(text):
    """Keycloak stores some lists as one text."""
    return json.loads(text) if text.startswith("[") else re.split("##|, ", text)


def leaves(node, path=""):
    """Every setting that has a value, as (path, last name, value)."""
    for key, value in node.items():
        if not path and key in STRUCTURE:
            continue
        here = f'{path}["{key}"]' if path else key
        if isinstance(value, dict):
            yield from leaves(value, here)
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            for each in value:
                yield from leaves(each, here)
        elif value not in (None, "", [], [""]):
            yield here, key, value


def sources(kc):
    """Title of each object as REPORT.md calls it, with what Keycloak returns for it."""
    acme = "/acme"
    events = kc.get(acme + "/events/config")
    yield "event settings", events
    yield "realm", {k: v for k, v in kc.get(acme).items() if k not in events}
    for client in kc.get(acme + "/clients"):
        title = "client " + client["clientId"]
        yield title, client
        for mapper in client.get("protocolMappers", []):
            yield f"mapper {mapper['name']} of {title}", mapper
        for role in kc.get(f"{acme}/clients/{client['id']}/roles?briefRepresentation=false"):
            yield f"role {client['clientId']}:{role['name']}", role
    for scope in kc.get(acme + "/client-scopes"):
        yield "client scope " + scope["name"], scope
        for mapper in scope.get("protocolMappers", []):
            yield f"mapper {mapper['name']} of client scope {scope['name']}", mapper
    for role in kc.get(acme + "/roles?briefRepresentation=false"):
        yield "default roles" if role["name"].startswith("default-roles-") else "role " + role["name"], role
    groups = kc.get(acme + "/groups?briefRepresentation=false")
    while groups:
        group = groups.pop()
        yield "group " + group["path"], group
        groups += kc.get(f"{acme}/groups/{group['id']}/children?briefRepresentation=false")
    for broker in kc.get(acme + "/identity-provider/instances"):
        title = "identity provider " + broker["alias"]
        yield title, broker
        for mapper in kc.get(f"{acme}/identity-provider/instances/{broker['alias']}/mappers"):
            yield f"mapper {mapper['name']} of {title}", mapper
    parts = kc.get(acme + "/components")
    for directory in (part for part in parts if part["providerId"] == "ldap"):
        title = "user federation " + directory["name"]
        yield title, directory
        for part in parts:
            if part.get("parentId") == directory["id"]:
                yield f"mapper {part['name']} of {title}", part
    for flow in kc.get(acme + "/authentication/flows"):
        if not flow["builtIn"]:
            yield "flow " + flow["alias"], flow
    for action in kc.get(acme + "/authentication/required-actions"):
        yield "required action " + action["alias"], action
    for each in kc.get(acme + "/organizations?briefRepresentation=false"):
        yield "organization " + each["name"], each


def missing(kc, project):
    """Settings that are in neither the code nor the report. Also returns how many it checked."""
    report = (project / "REPORT.md").read_text()
    sections = dict(part.split("\n", 1) for part in report.split("\n## ")[1:])
    addresses = dict(re.findall(r"(?m)^- (.*) → `(.*)`$", sections["Adopted"]))
    blocks = {}
    for path in project.glob("*.tf"):
        for block in re.split(r"(?m)^(?=resource )", path.read_text()):
            head = re.match(r'resource "(\w+)" "(\w+)"', block)
            if head:
                blocks[f"{head[1]}.{head[2]}"] = block[: block.index("\n}\n")]
    lines = [line[2:] for name, text in sections.items() if name != "Adopted"
             for line in text.splitlines() if line.startswith("- ")]
    lost, count = [], 0
    for title, source in sources(kc):
        address = addresses.get(title)
        if address is None:
            owner = title.split(" of ", 1)[1] if title.startswith("mapper ") else ""
            if title.startswith("role ") and ":" in title:
                owner = "client " + title[5:].split(":")[0]
            if owner and owner not in addresses:
                continue
            # Left out as a whole, which one line has to say.
            named = any(line == title or line.startswith(title + ":") for line in lines)
            if not named and str(source.get("id")) not in " ".join(lines):
                lost.append(title)
            continue
        block = blocks[address]
        code = "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))
        keys = [plain(key) for key in re.findall(r'(?m)^\s*"?([\w. /:-]+?)"? +[={]', code)]
        owned = ", ".join(
            line.split(": ", 1)[1] for line in lines
            if ": " in line and (line.startswith(title + ": ") or f"`{address}`" in line.split(": ")[0]))
        code = code.lower()
        named = {plain(name) for name in re.split(r", |\. |\(", owned)}
        for path, name, value in leaves(source):
            count += 1
            wanted = {plain(name), SPELLING.get(name, plain(name))}
            texts = [t for t in (value if isinstance(value, list) else [value]) if isinstance(t, str)]
            distinct = [t for t in texts if len(t) > 5 and t != "**********"]
            written = distinct and all(
                quoted(t) in code or all(quoted(part) in code for part in parts(t)) for t in distinct)
            # A long value has to be there itself. For flags and numbers the name has to do.
            spelled = (not distinct or name in SPELLING) and any(
                alike(w, k) for w in wanted for k in keys)
            reported = plain(path) in named or any(alike(w, n) for w in wanted for n in named)
            if not (written or spelled or reported):
                lost.append(f"{title}: {path}")
    return sorted(set(lost)), count

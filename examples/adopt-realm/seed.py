"""Builds a realm with every kind of secret Keycloak stores. All values are generated per run."""

import base64
import hashlib
import json
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


class Keycloak:
    """Small admin client. Only the test uses it, never the tool under test."""

    def __init__(self, url, password):
        self.url, self.password, self.bearer, self.expires = url, password, "", 0

    def wait(self):
        for _ in range(180):
            try:
                urllib.request.urlopen(self.url + "/realms/master", timeout=3).read()
                return
            except OSError:
                time.sleep(1)
        raise SystemExit("Keycloak did not start. Check free memory in Docker.")

    def token(self):
        if time.time() > self.expires:
            form = {"grant_type": "password", "client_id": "admin-cli", "username": "root"}
            data = urllib.parse.urlencode({**form, "password": self.password}).encode()
            url = self.url + "/realms/master/protocol/openid-connect/token"
            with urllib.request.urlopen(url, data, timeout=30) as reply:
                self.bearer = json.load(reply)["access_token"]
            self.expires = time.time() + 30
        return self.bearer

    def call(self, method, path, body=None):
        request = urllib.request.Request(
            self.url + "/admin/realms" + path,
            None if body is None else json.dumps(body).encode(),
            {"Authorization": "Bearer " + self.token(), "Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as reply:
                text = reply.read()
                location = reply.headers.get("Location", "")
        except urllib.error.HTTPError as error:
            raise SystemExit(f"{method} {path}: HTTP {error.code} {error.read()[:300]}") from None
        if method == "POST" and location:
            return location.rsplit("/", 1)[1]
        return json.loads(text) if text else None

    def attempt(self, method, path, body):
        """For calls that Keycloak answers with an error by design."""
        try:
            self.call(method, path, body)
        except SystemExit:
            pass

    def get(self, path):
        return self.call("GET", path)


# Quotes, slashes, plus and percent signs make each encoding of a canary look different.
def canary(name):
    return f'cn-{name}"/+%&{secrets.token_urlsafe(24)}'


def private_key():
    command = ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def free_texts():
    """Secrets that only their looks give away. They sit under harmless names, where people paste them."""
    def part(node):
        return base64.urlsafe_b64encode(json.dumps(node).encode()).decode().rstrip("=")

    word = secrets.token_urlsafe
    return {
        "realm attribute": secrets.token_hex(24),
        "realm title": word(33),
        "client link": word(33),
        "client description": "Kx7" + secrets.token_hex(5) + "!",
        "client attribute": word(33),
        "client scope description": ".".join((part({"alg": "HS256"}), part({"sub": "mia"}), word(33))),
        "role attribute": "gh" + "p_" + secrets.token_hex(18),
        "role description": "AK" + "IA" + base64.b32encode(secrets.token_bytes(10)).decode(),
        "group attribute": "xox" + "b-" + "-".join(str(secrets.randbelow(10**12)) for _ in range(2)) + "-" + word(33),
        "group name": base64.b64encode(secrets.token_bytes(33)).decode().replace("/", "a"),
        "organization attribute": base64.b64encode(secrets.token_bytes(32)).decode(),
        "claim mapper": private_key(),
        "partner mapper": "sk_" + "live_" + secrets.token_hex(16),
        "directory mapper": word(33),
        "flow setting": word(33),
        "partner address": "pw" + secrets.token_hex(6),
        "text name": word(33),
        "login text": "hv" + "s." + word(33),
    }


def ordinary():
    """Values that look odd and are no secrets. They have to be in the code."""
    public = subprocess.run(["openssl", "pkey", "-pubout"], input=private_key(), check=True,
                            capture_output=True, text=True).stdout
    return {
        "tenant": str(uuid.uuid4()),
        "build": hashlib.sha256(secrets.token_bytes(8)).hexdigest(),
        "partner.key": public,
        "help": "https://help.example.test/search?page=2&lang=de&topic=password-reset",
        "scopes": "openid profile email offline_access urn:example:params:orders:read-only",
        "analytics": f"{secrets.randbelow(10**12)}-" + secrets.token_hex(16) + ".apps.googleusercontent.com",
        "theme": "corporate_identity_theme_with_large_buttons",
        "hint": "Passwort vergessen? Bitte die Personalabteilung fragen.",
    }


def seed(kc, sink):
    """Creates realm acme and returns its secrets by name."""
    kinds = ["portal", "spa-backend", "jwt-client", "inspector", "helpdesk", "onboarding"]
    kinds += ["deploy-bot", "oidc-idp", "google-idp", "smtp", "ldap", "captcha", "overpowered"]
    secret = {kind: canary(kind) for kind in kinds}
    pem = private_key()
    secret["signing-key"] = "".join(pem.splitlines()[1:-1])
    secret["saml-key"] = "".join(private_key().splitlines()[1:-1])

    kc.call("POST", "", {
        "realm": "acme", "enabled": True, "sslRequired": "none", "displayName": "Acme",
        "bruteForceProtected": True, "accessTokenLifespan": 240, "organizationsEnabled": True,
        "passwordPolicy": "length(12)", "eventsEnabled": True, "eventsExpiration": 86400,
        "internationalizationEnabled": True, "supportedLocales": ["de", "en"], "defaultLocale": "de",
        "smtpServer": {"host": sink.host, "port": str(sink.port["smtp"]), "from": "acme@example.test",
                       "auth": "true", "user": "mailer", "password": secret["smtp"]},
    })
    acme = "/acme"

    def client(client_id, roles=None, **more):
        body = {"clientId": client_id, "protocol": "openid-connect", "fullScopeAllowed": False,
                "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
                "publicClient": False, **more}
        uuid = kc.call("POST", acme + "/clients", body)
        if roles is not None:
            user = kc.get(f"{acme}/clients/{uuid}/service-account-user")["id"]
            given = [kc.get(f"{acme}/clients/{management}/roles/{role}") for role in roles]
            if given:
                kc.call("POST", f"{acme}/users/{user}/role-mappings/clients/{management}", given)
                kc.call("POST", f"{acme}/clients/{uuid}/scope-mappings/clients/{management}", given)
            kc.call("PUT", f"{acme}/clients/{uuid}/optional-client-scopes/{admin_api}")
        return uuid

    management = kc.get(acme + "/clients?clientId=realm-management")[0]["id"]
    admin_api = next(s["id"] for s in kc.get(acme + "/client-scopes") if s["name"] == "kc-admin-api")
    account = {"serviceAccountsEnabled": True}
    reader = ["view-realm", "view-clients", "view-users", "view-identity-providers", "view-events",
              "view-organizations"]
    client("inspector", reader, secret=secret["inspector"], **account)
    client("overpowered", ["realm-admin"], secret=secret["overpowered"], **account)
    client("helpdesk", ["view-users"], secret=secret["helpdesk"], **account)
    client("onboarding", ["view-users", "manage-users"], secret=secret["onboarding"], **account)
    client("deploy-bot", [], secret=secret["deploy-bot"], **account)

    orders = client("orders-api", bearerOnly=True)
    for name in ("read", "write", "refund"):
        kc.call("POST", f"{acme}/clients/{orders}/roles", {"name": name, "description": f"May {name}"})
    portal = client("portal", secret=secret["portal"], standardFlowEnabled=True,
                    redirectUris=["https://portal.example.test/*"], webOrigins=["+"],
                    attributes={"pkce.code.challenge.method": "S256"})
    client("spa", publicClient=True, standardFlowEnabled=True, redirectUris=["https://spa.example.test/*"])
    client("spa-backend", secret=secret["spa-backend"], standardFlowEnabled=True,
           redirectUris=["https://api.example.test/cb"],
           attributes={"client.secret.rotated": secret["spa-backend"] + "-old"})
    secret["rotated"] = secret["spa-backend"] + "-old"
    client("jwt-client", secret=secret["jwt-client"], standardFlowEnabled=True,
           clientAuthenticatorType="client-secret-jwt", redirectUris=["https://jwt.example.test/cb"])
    kc.call("POST", acme + "/clients", {
        "clientId": "legacy-saml", "protocol": "saml", "redirectUris": ["https://saml.example.test/*"],
        "attributes": {"saml.assertion.signature": "true", "saml_name_id_format": "email",
                       "saml.signing.private.key": secret["saml-key"]}})

    def role(name, *parts):
        kc.call("POST", acme + "/roles", {"name": name, "description": f"Business role {name}"})
        made = kc.get(f"{acme}/roles/{name}")
        if parts:
            kc.call("POST", f"{acme}/roles-by-id/{made['id']}/composites", list(parts))
        return kc.get(f"{acme}/roles/{name}")

    api = {n: kc.get(f"{acme}/clients/{orders}/roles/{n}") for n in ("read", "write", "refund")}
    clerk = role("clerk", api["read"], api["write"])
    manager = role("manager", clerk, api["refund"])
    default = kc.get(acme + "/roles/default-roles-acme")["id"]
    kc.call("POST", f"{acme}/roles-by-id/{default}/composites", [api["read"]])
    kc.call("POST", f"{acme}/clients/{portal}/scope-mappings/clients/{orders}", list(api.values()))
    kc.call("POST", f"{acme}/clients/{portal}/scope-mappings/realm", [clerk])

    staff = kc.call("POST", acme + "/groups", {"name": "staff", "attributes": {"site": ["north"]}})
    leads = kc.call("POST", f"{acme}/groups/{staff}/children", {"name": "leads"})
    kc.call("POST", f"{acme}/groups/{staff}/role-mappings/realm", [clerk])
    kc.call("POST", f"{acme}/groups/{leads}/role-mappings/realm", [manager])
    guests = kc.call("POST", acme + "/groups", {"name": "guests"})
    kc.call("PUT", f"{acme}/default-groups/{guests}")

    scope = kc.call("POST", acme + "/client-scopes", {
        "name": "orders", "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"},
        "protocolMappers": [{
            "name": "orders-audience", "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": "orders-api", "access.token.claim": "true"}}]})
    kc.call("POST", f"{acme}/client-scopes/{scope}/scope-mappings/clients/{orders}", [api["read"]])
    kc.call("PUT", f"{acme}/clients/{portal}/default-client-scopes/{scope}")
    kc.call("POST", f"{acme}/clients/{portal}/protocol-mappers/models", {
        "name": "site", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {"user.attribute": "site", "claim.name": "site", "access.token.claim": "true"}})

    idps = acme + "/identity-provider/instances"
    kc.call("POST", idps, {
        "alias": "partner", "providerId": "oidc", "enabled": True, "displayName": "Partner",
        "config": {"clientId": "acme", "clientSecret": secret["oidc-idp"],
                   "authorizationUrl": "https://idp.example.test/auth",
                   "tokenUrl": f"http://{sink.host}:{sink.port['http']}/token", "clientAuthMethod": "client_secret_post"}})
    kc.call("POST", f"{idps}/partner/mappers", {
        "name": "to-clerk", "identityProviderAlias": "partner",
        "identityProviderMapper": "oidc-hardcoded-role-idp-mapper",
        "config": {"role": "clerk", "syncMode": "INHERIT"}})
    kc.call("POST", idps, {
        "alias": "google", "providerId": "google", "enabled": True,
        "config": {"clientId": "acme-google", "clientSecret": secret["google-idp"]}})
    kc.call("POST", idps, {
        "alias": "corporate", "providerId": "saml", "enabled": True,
        "config": {"idpEntityId": "https://corp.example.test", "entityId": "acme",
                   "singleSignOnServiceUrl": "https://corp.example.test/sso"}})

    # Two objects that Keycloak made and the owner changed. They must be adopted as well.
    phone = next(s for s in kc.get(acme + "/client-scopes") if s["name"] == "phone")
    kc.call("PUT", f"{acme}/client-scopes/{phone['id']}", {**phone, "description": "For the helpdesk"})
    console = kc.get(acme + "/clients?clientId=account-console")[0]
    kc.call("PUT", f"{acme}/clients/{console['id']}",
            {**console, "webOrigins": ["https://portal.example.test"]})

    parent = kc.get(acme)["id"]
    kc.call("POST", acme + "/components", {
        "name": "directory", "providerId": "ldap", "parentId": parent,
        "providerType": "org.keycloak.storage.UserStorageProvider",
        "config": {k: [v] for k, v in {
            "enabled": "true", "vendor": "other", "editMode": "READ_ONLY", "importEnabled": "true",
            "usernameLDAPAttribute": "uid", "rdnLDAPAttribute": "uid", "uuidLDAPAttribute": "entryUUID",
            "userObjectClasses": "inetOrgPerson", "connectionUrl": f"ldap://{sink.host}:{sink.port['ldap']}",
            "usersDn": "ou=people,dc=example,dc=test", "authType": "simple", "searchScope": "1",
            "bindDn": "cn=reader,dc=example,dc=test", "bindCredential": secret["ldap"]}.items()}})
    kc.call("POST", acme + "/components", {
        "name": "imported-key", "providerId": "rsa", "parentId": parent,
        "providerType": "org.keycloak.keys.KeyProvider",
        "config": {"privateKey": [pem], "priority": ["50"], "enabled": ["true"], "active": ["true"],
                   "algorithm": ["RS256"]}})

    kc.call("POST", acme + "/authentication/flows/registration/copy", {"newName": "acme registration"})
    flow = urllib.parse.quote("acme registration registration form")
    kc.call("POST", f"{acme}/authentication/flows/{flow}/executions/execution",
            {"provider": "registration-recaptcha-action"})
    captcha = next(e for e in kc.get(f"{acme}/authentication/flows/acme%20registration/executions")
                   if e.get("providerId") == "registration-recaptcha-action")
    kc.call("POST", f"{acme}/authentication/executions/{captcha['id']}/config", {
        "alias": "captcha", "config": {"site.key": "public", "secret.key": secret["captcha"]}})
    kc.call("PUT", acme, {**kc.get(acme), "registrationFlow": "acme registration"})
    kc.call("POST", acme + "/organizations", {
        "name": "northwind", "alias": "northwind", "domains": [{"name": "northwind.example.test"}]})
    kc.call("POST", acme + "/users", {"username": "mia", "enabled": True, "groups": ["/staff/leads"]})
    return secret


def paste(kc):
    """Puts secrets and look-alikes into free text all over the realm. Returns both, and the
    random value of a client attribute that the owner declares to be no secret."""
    acme, text, plain, declared = "/acme", free_texts(), ordinary(), secrets.token_hex(20)

    def change(path, edit):
        node = kc.get(acme + path)
        edit(node)
        kc.call("PUT", acme + path, node)

    def find(path, key, value):
        return next(each["id"] for each in kc.get(acme + path) if each.get(key) == value)

    change("", lambda realm: (
        realm["attributes"].update({"reporting": text["realm attribute"], "support.tenant": plain["tenant"]}),
        realm.update(displayNameHtml=f'<img src="https://cdn.example.test/logo?sig={text["realm title"]}">')))
    portal = "/clients/" + find("/clients", "clientId", "portal")
    change(portal, lambda client: (
        client.update(baseUrl=f"https://portal.example.test/start?invite={text['client link']}",
                      description=f"Test login: demo, password: {text['client description']}"),
        client["attributes"].update({"legacy": text["client attribute"], "partner.key": plain["partner.key"],
                                     "help": plain["help"]})))
    change("/clients/" + find("/clients", "clientId", "spa"), lambda client: (
        client.update(baseUrl=plain["help"]),
        client["attributes"].update({"release": declared, "analytics": plain["analytics"]})))
    kc.call("POST", f"{acme}{portal}/protocol-mappers/models", {
        "name": "partner-access", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {"claim.name": "partner", "claim.value": text["claim mapper"], "access.token.claim": "true"}})
    change("/client-scopes/" + find("/client-scopes", "name", "orders"), lambda scope: scope.update(
        description="Example: " + text["client scope description"]))

    clerk = "/roles-by-id/" + kc.get(acme + "/roles/clerk")["id"]
    change(clerk, lambda role: (
        role.update(description="Upload with " + text["role description"]),
        role["attributes"].update({"upload": [text["role attribute"]], "scopes": [plain["scopes"]]})))
    staff = "/groups/" + find("/groups", "name", "staff")
    change(staff, lambda group: group["attributes"].update(
        {"chat": [text["group attribute"]], "hint": [plain["hint"]], "theme": [plain["theme"]]}))
    kc.call("POST", acme + "/groups", {"name": text["group name"]})
    kc.call("POST", acme + "/organizations", {
        "name": "southwind", "alias": "southwind", "domains": [{"name": "southwind.example.test"}],
        "attributes": {"import": [text["organization attribute"]]}})

    change("/identity-provider/instances/partner", lambda partner: partner["config"].update(
        authorizationUrl=f"https://acme:{text['partner address']}@idp.example.test/auth"))
    for name, value in (("contract", text["partner mapper"]), ("site", "north")):
        kc.call("POST", acme + "/identity-provider/instances/partner/mappers", {
            "name": name, "identityProviderAlias": "partner",
            "identityProviderMapper": "hardcoded-attribute-idp-mapper",
            "config": {"syncMode": "INHERIT", "attribute": name, "attribute.value": value}})
    kc.call("POST", acme + "/components", {
        "name": "contract", "providerId": "hardcoded-attribute-mapper",
        "parentId": find("/components", "providerId", "ldap"),
        "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
        "config": {"user.model.attribute": ["contract"], "attribute.value": [text["directory mapper"]]}})
    kc.call("POST", acme + "/authentication/flows", {
        "alias": "partner login", "providerId": "basic-flow", "topLevel": True, "builtIn": False})
    kc.call("POST", acme + "/authentication/flows/partner%20login/executions/execution",
            {"provider": "identity-provider-redirector"})
    step = kc.get(acme + "/authentication/flows/partner%20login/executions")[0]["id"]
    kc.call("POST", f"{acme}/authentication/executions/{step}/config",
            {"alias": "redirect", "config": {"defaultProvider": text["flow setting"]}})
    kc.call("POST", acme + "/localization/en", {
        "partnerHint": "Use " + text["login text"], "welcome": "Password reset takes 5 minutes"})
    kc.call("POST", acme + "/localization/de", {text["text name"]: "Willkommen"})
    change("/organizations/" + find("/organizations", "name", "northwind"), lambda each: each.update(
        attributes={"build": [plain["build"]]}))
    return text, plain, declared

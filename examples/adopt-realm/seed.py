"""Builds a realm with every kind of secret Keycloak stores. All values are generated per run."""

import json
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request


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

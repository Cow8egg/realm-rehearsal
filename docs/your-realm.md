# Checking your own realm

`./lab verify --config FILE` needs JDK 21, Maven and two files that you write. It starts no container and needs neither Docker nor Terraform. The first call compiles the tool. [examples/keycloak-admin](../examples/keycloak-admin) is a complete pair of files for an API this project did not write: Keycloak's own user administration.

## 1. Say who calls what

`verify.json` names two servers, the callers and the routes. Unknown keys, duplicate keys and wrong types are refused with their location.

```json
{
  "keycloak": "https://sso.example.test",
  "realm": "shop",
  "api": "https://orders.example.test",
  "apiClient": "orders-api",
  "audience": "orders-api",
  "contract": "contract.csv",
  "resource": {
    "id": "1001",
    "create": {"caller": "clerk", "method": "POST", "path": "/orders",
               "body": {"note": "probe-{uuid}"}, "id": "/id"},
    "delete": {"caller": "manager", "method": "DELETE", "path": "/orders/{id}"}
  },
  "observe": {"caller": "manager", "path": "/orders/{id}", "fields": {"status": "/status"}},
  "routes": [
    {"method": "GET", "path": "/orders/{id}"},
    {"method": "POST", "path": "/orders/{id}/refund", "body": {"reason": "probe"}}
  ],
  "callers": {
    "anonymous": {"grant": "none"},
    "clerk": {"grant": "client_credentials", "client": "clerk-bot",
              "secret": {"env": "CLERK_SECRET"}, "roles": ["order-read", "order-write"]},
    "manager": {"grant": "password", "client": "test-login", "user": "test-manager",
                "password": {"file": "/run/secrets/manager"},
                "roles": ["order-read", "order-write", "order-refund"]},
    "unsigned": {"attack": "alg-none", "from": "manager"}
  },
  "admin": {"grant": "client_credentials", "client": "realm-inspector",
            "secret": {"env": "INSPECTOR_SECRET"}, "scope": "kc-admin-api"},
  "untestedRoles": ["order-export"]
}
```

| Key | Meaning |
|---|---|
| `keycloak`, `api` | Base URLs, or `{"env": NAME}`. Plain http is accepted for loopback, or with `"allowHttp": true`. |
| `issuer` | Only if Keycloak reports an issuer other than `keycloak` + `/realms/` + `realm`. |
| `apiClient` | The client whose roles the API reads from `resource_access`. Leave it out if the API reads realm roles. |
| `audience` | Expected in every genuine token. A caller can override it to test a foreign audience. |
| `resource` | `"fresh": true` if any random UUID is a valid resource. Otherwise an existing `id` for read-only runs, a `create` call for full runs, or both. `create.id` is a JSON pointer or `header:Location`. |
| `observe` | A GET by a separate caller and the fields it compares before and after each probe. Required as soon as a route can change something. |
| `routes[].before` | Set-up calls on the new resource, such as closing a ticket before testing reopen. |
| `callers.*.roles` | The API roles you believe the token carries. Optional. With it, a surplus or missing role fails the run even if every status matches. |
| `admin` | A client that can read the realm: `view-realm`, `view-users` and `view-clients`. Optional. It enables the comparison with live roles and the role paths in the report. Keycloak 26.8 also wants the client scope `kc-admin-api` in its token. |
| `untestedRoles` | Live roles you knowingly leave out. They are printed in every report. |
| `clockSkewSeconds` | Leeway your API grants after expiry. Spring Security uses 60 by default. The `expired` attack waits that long. |

**Grants.** `none`, `client_credentials`, `password` for test users of a client with direct access grants, and `bearer` with a `token` obtained elsewhere, for example after an MFA login. A credential is always `{"env": NAME}` or `{"file": PATH}`. A literal value is refused, and the message does not repeat it.

**Attacks.** Each derives from a caller that must itself be accepted somewhere, or the refusal would prove nothing.

| Attack | What the API receives |
|---|---|
| `expired` | A genuine token after its real expiry. Needs a client with an access token lifespan of at most 90 seconds. |
| `bad-signature` | A genuine token with one signature bit flipped. |
| `edited-claims` | A genuine token with `claims` merged into the payload and the old signature. |
| `self-signed` | The same header and claims signed with a new RSA key. |
| `alg-none` | The same claims, no signature. |
| `hs256-key` | HMAC signed with the realm's public key, for verifiers that trust the header. |

A wrong audience is an ordinary caller with another `scope`. A wrong issuer is an ordinary caller with another `realm`.

## 2. Write down what should happen

```csv
caller,method,path,status,effect
anonymous,*,*,401,none
clerk,GET,/orders/{id},200,none
clerk,POST,/orders/{id}/refund,403,none
manager,GET,/orders/{id},200,none
manager,POST,/orders/{id}/refund,204,status=refunded
unsigned,*,*,401,none
```

`effect` is the exact set of observed fields that change: `none`, `absent` for a deleted resource, or `field=value`, joined with `;`. Every caller needs a row for every route. `*,*` covers all routes of one caller but may only deny. A missing row, a second row or a role in Keycloak that no caller declares stops the run before the first probe.

Write this file from the policy, not from the realm. A contract generated from the thing it checks agrees with every mistake in it.

## 3. Look before you send

```bash
./lab verify --config verify.json --plan
./lab verify --config verify.json
./lab verify --config verify.json --allow-state-changes orders.example.test
```

The first command sends nothing and lists every call. The second sends GET and HEAD only and exits 3 if that left rows open. The third sends everything. It repeats the API host so that a wrong file cannot reach production by accident. A probe that should be denied counts as state-changing too, because the point is that it might not be.

Even a read-only run asks Keycloak for tokens, which creates login events and sessions.

| Exit | Meaning |
|---:|---|
| 0 | Every row was sent and matched. |
| 1 | The contract is violated. |
| 2 | Wrong input, a gap in the contract or an undeclared live role. No probe was sent. |
| 3 | Everything sent matched, but some rows were not sent. |
| 4 | A server, set-up call or credential failed. Nothing can be concluded. |

Redirects are never followed and proxies are not used. Responses, tokens and secrets are not printed. For a private certificate authority set `JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/path/to/truststore`.

## Limits

- It tests the callers, routes and states you list. It does not discover routes or users, and compares only role names with the live realm.
- Each probe uses one resource in one state. Rules that depend on ownership, tenant or amount need their own caller or `before` step.
- Role paths come from Keycloak's direct, group, composite, default and scope assignments. Fine-grained authorization policies and custom token mappers are not traced.
- Probes run one after another. If you interrupt a full run, its last test resource can stay behind.
- Opaque tokens, DPoP and mTLS-bound tokens are not supported.

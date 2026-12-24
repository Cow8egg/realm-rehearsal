# Turning a live realm into OpenTofu code

`./lab adopt` reads a realm through the admin API and writes a project that takes it over with `import` blocks. It succeeds only if OpenTofu plans imports and nothing else. `./lab tofu` then plans and applies that project with an encrypted state.

You need JDK 21, Maven and [OpenTofu](https://opentofu.org) 1.11 or later. Terraform is refused because it cannot encrypt its state.

## Steps

**1. Create a reader.** Add a confidential client with a service account to the realm. Give the account these roles of `realm-management`, and assign the same roles to the client's scope: `view-realm`, `view-clients`, `view-users`, `view-identity-providers`, `view-events`, `view-organizations`. Add the optional client scope `kc-admin-api`. Discovery sends only GET requests. If the credential can do more, the command says what.

**2. Describe it.**

```json
{
  "keycloak": "https://sso.example.test",
  "realm": "shop",
  "keycloakVersion": "26.8.4",
  "credential": {"grant": "client_credentials", "client": "realm-reader",
                 "secret": {"env": "READER_SECRET"}, "scope": "kc-admin-api"},
  "applyCredential": {"grant": "client_credentials", "client": "realm-manager",
                      "secret": {"env": "MANAGER_SECRET"}, "scope": "kc-admin-api"},
  "state": {"gcp": {"project": "my-project", "location": "europe-west3",
                    "bucket": "my-project-tofu-state", "keyRing": "tofu", "key": "state",
                    "prefix": "keycloak/shop", "people": ["ada@example.test"]}}
}
```

`notSecret` is optional and explained [below](#secrets-under-harmless-names). Credentials are `{"env": NAME}` or `{"file": PATH}`. A literal value is refused. `applyCredential` is optional and used only to apply a plan that changes something. Without a Google account, use `"state": {"local": {"passphrase": {"env": NAME}}}`: the state is then a local file, encrypted with that passphrase.

**3. Generate.** `./lab adopt --config shop.json --out shop` needs no Google login. The new directory holds the code, `REPORT.md` and, for Google, `bootstrap/`.

**4. Create key and bucket once.** Read `shop/bootstrap/main.tf`, then apply it yourself with your own Google rights. It defines a key with 90-day rotation, a versioned bucket with uniform access and public access prevention, and grants for the listed people. No command here applies it.

**5. Take over.**

```bash
gcloud auth login
./lab tofu shop plan     # exits 1 if anything beyond imports would happen
./lab tofu shop apply    # refuses changes unless you add --allow-changes
```

Later, `plan` reports drift with exit 1. It prints addresses and attribute names, never values. "Changed outside OpenTofu" marks drift that OpenTofu itself ignores: the next `apply` records it in the state and leaves Keycloak as it is.

## What is adopted

Realm settings, events, clients, roles, composites, default roles, groups and their roles, default groups, client scopes, protocol mappers, scope mappings, service account roles, identity providers and mappers, LDAP and its mappers, organizations, and your own authentication flows.

Built-in clients, roles, scopes, flows and policies stay out if they match the fingerprint of a fresh Keycloak 26.8.4 realm. If you changed one, it is adopted, or named as a gap where the provider cannot do that. On another Keycloak version more built-in objects may look changed.

### What `REPORT.md` accounts for

The provider reads less than it writes. On import it ignores, for example, custom attributes of the realm and of clients, and all settings of an identity provider mapper. So `adopt` compares Keycloak's answer with the provider's, setting by setting. What the provider missed goes into the code where the provider has a place for it, `extra_config` for instance. Each setting Keycloak returned is then in the code or named in the report, never with its value:

| Section | Meaning |
|---|---|
| Not adopted | Whole objects that stay out, with the reason |
| Looks like a secret | Settings kept out of the code, and whether the encrypted state has the value |
| Take over | Objects that OpenTofu may not update yet |
| Not in the code | Settings the provider cannot express |
| Not compared | Settings whose drift OpenTofu does not report |
| At the provider's default | In the state only. Drift is reported |
| Nothing would be lost | Not read, but at Keycloak's default or set by Keycloak |

In the test realm the objects left out are an imported signing key, a captcha setting that contains a secret, workflows, which a reader may not see, and five objects with a pasted secret. Users are never exported.

### Objects you have to take over

An update by the provider replaces some objects as a whole. If you renamed an identity provider mapper right after a plain import, its settings would be erased. Measured with provider 5.12.0, the same happens to realm attributes and brute force protection, to custom settings of identity providers, and to the cache policy of a user directory. Clients, client scopes, roles and groups keep what an update does not mention.

Objects at risk therefore get `ignore_changes = all`. Nothing you edit there reaches Keycloak until you take the object over, and `./lab tofu` names these objects at every `plan` and `apply`:

1. Do what the comment above `ignore_changes` says. Either delete the block or replace `all` with the given list.
2. If the comment names settings that could be erased, add them first, a secret as a variable marked `sensitive`. It then enters the encrypted state.
3. Run `plan`. It should only set what the report lists under "Take over". Then run `apply --allow-changes`.

In other objects, a setting listed in `ignore_changes` stays as Keycloak has it. Remove it from the list to manage it.

## Which secret goes where

Measured by [the test](../examples/adopt-realm/run.py) in the decrypted state, for Keycloak 26.8.4 and provider 5.12.0.

| Secret | Generated code | State, read-only credential | State, credential that manages clients | Write-only argument to replace it |
|---|---|---|---|---|
| Client secret | absent | absent | **present, encrypted** | `client_secret_wo` |
| Rotated old client secret | absent | absent | absent | none |
| SAML client private key | absent | absent | absent | none |
| Identity provider secret | mask | absent | absent | `client_secret_wo` |
| SMTP password | mask | absent | absent | `password_wo` |
| LDAP bind password | mask | absent | absent | `bind_credential_wo` |
| Captcha secret in a flow | not adopted | absent | absent | none |
| Realm signing key | not adopted | absent | absent | none |
| Secret pasted into another setting | absent, reported | **some present, encrypted** (next section) | the same | none |
| Admin credentials, access tokens, passphrase | absent | absent | absent | not applicable |

The mask is the `**********` that Keycloak returns. Sent back, it means "keep what you have".

Client secrets are the one kind Keycloak shows to an account that may manage clients, and the provider then copies them into the state. That is why `./lab tofu` plans with `credential` and switches to `applyCredential` only to carry out the finished plan. In the test the decrypted state holds none of the secrets in the other rows after adoption, after a change to four resources, or after replacing four secrets. The decrypted plan that replaces them holds none either.

A client that OpenTofu creates is different: unless you give it `client_secret_wo`, the secret Keycloak generates can enter the encrypted state.

### Secrets under harmless names

People paste secrets into descriptions, attributes and addresses. `adopt` checks every value it is about to write, whatever its setting is called, for:

- known token formats, among them GitHub, GitLab, Slack, AWS, Google, Stripe, npm and Vault,
- private keys (PEM, or base64 without a frame), JWTs and password hashes,
- passwords in addresses, and parameters such as `token`, `key` or `sig`,
- "password: x1y2z3" in a text, and secret names inside a JSON value,
- long text that looks random, and any repetition of a secret found elsewhere.

What happens to the value depends on where it is:

| Place | Handling | Decrypted state |
|---|---|---|
| Protocol or LDAP mapper, organization, required action, settings of a login step | The object is not adopted | absent |
| Name of an object | The object is not adopted and reported by its id | absent |
| Attribute of the realm, a client or a client scope, setting of an identity provider mapper, custom setting of an identity provider | Left out of the code | absent |
| Attribute of a role or group, description, address, login text, setting of an identity provider or directory that the provider reads | Left out of the code, with `ignore_changes` | **present, encrypted** |

The last row cannot be avoided without giving up the object, because the provider reads these settings itself. If the provider insists on a value, such as the login address of an identity provider, the code has a placeholder with `withheld` that `ignore_changes` keeps from being sent.

If a setting is no secret, copy its entry from the report into `adopt.json` and adopt again:

```json
"notSecret": ["client spa: attributes[\"release\"]"]
```

An entry covers one setting of one object. Patterns, bare object names and anything that itself looks like a secret are refused, so the check cannot be switched off.

**What this can miss.** A short or word-like password under a harmless name, such as `Summer2026!` in a group attribute. UUIDs, hexadecimal text under 24 characters and numbers used as secrets. Random text under a name that ends in `id` or `hash`, or that contains words such as `cert`, `public`, `commit` or `version`, because public values look the same. About 3 of 1,000 random texts with 20 characters and 1 of 1,000 with 24. Read the code before you commit it.

## Replacing a secret

```hcl
variable "partner_secret" {
  type      = string
  ephemeral = true
}

resource "keycloak_oidc_identity_provider" "partner" {
  client_secret_wo         = var.partner_secret # instead of client_secret
  client_secret_wo_version = "1"                # raise it for the next replacement
  # ...
}
```

Set `TF_VAR_partner_secret`, then run `plan` and `apply --allow-changes`. The value goes to Keycloak and is stored in neither plan nor state. Do this as well before you change the host, port or user of the mail server or directory, because Keycloak does not keep a masked password for a new destination.

## Who can read the state

State and plan are encrypted with AES-GCM and `enforced = true`, without a fallback. With Google, each data key is wrapped by your Cloud KMS key. The state is readable only by people allowed to use that key. Those people can print it with `tofu state pull` or `tofu show -json`. They are the accounts in `people`, plus anyone who inherits use of the key from the project, folder or organization, or who may change its access list.

`./lab tofu` stops before OpenTofu starts if `encryption.tf` is missing or differs from `adopt.json`, if another file could override it, if `TF_ENCRYPTION` or `TF_CLI_ARGS` is set, or if the program is Terraform or an older OpenTofu. After each run it checks that the plan, and a local state, are really encrypted. Someone who can edit the project and run `tofu` directly can bypass this wrapper, so protect the repository.

### The two Google logins

`gcloud auth login` logs in the command line tool. `gcloud auth application-default login` stores a second credential for libraries, which OpenTofu would normally pick up. `./lab tofu` needs only the first: it asks `gcloud auth print-access-token` for a token of about an hour and hands it to OpenTofu's `gcs` backend and `gcp_kms` key provider as `GOOGLE_OAUTH_ACCESS_TOKEN`. Key files and service accounts are refused. To call `tofu` directly, export that variable yourself.

## What the test proves

`python3 examples/adopt-realm/run.py` needs Docker, starts its own Keycloak and fills a realm with generated secrets of every kind above. It then requires:

- the contract of the [admin API example](../examples/keycloak-admin) and an export of the realm by its administrator to be identical before and after adoption,
- every setting Keycloak returns to be in the code or named in `REPORT.md`, checked by [separate code](../examples/adopt-realm/account.py) that has to notice when a line is removed from either,
- no secret in any file, output, error or sampled process argument, raw or in JSON, URL, hex and base64 form. This includes 18 secrets pasted under harmless names, while eight look-alikes, among them a UUID, a digest and a public key, have to be in the code,
- the same search to find secrets in plan and state once encryption is removed,
- an unrelated change to a client, client scope, role, group and login text that each hold a pasted secret to leave it in place,
- taking over every protected object to lose nothing,
- drift to be named, and a wrong or missing passphrase to open nothing,
- every weakened encryption setting to be refused,
- a wrong credential, a server error that quotes secrets, and an interrupted run to leave nothing behind,
- Keycloak to still use its stored mail, directory and partner secrets after a change, which three small servers confirm by receiving them.

## Not verified

**The Google path has not been run against a real account.** The test initializes and validates the generated code and bootstrap without contacting Google Cloud, checks the login messages with a stand-in `gcloud`, and confirms that an unusable token ends the run with nothing written. To check your own project after step 4:

```bash
bash examples/adopt-realm/verify-google.sh shop
```

It confirms that no login means no access, applies the imports, reads the raw object to see that it is encrypted, checks the bucket settings and prints who may use the key.

Other limits: credentials and tokens are passed to OpenTofu in its environment, which other processes of the same user can read. Process arguments are sampled about every 50 milliseconds, so a shorter-lived one could be missed. Access tokens are not renewed during a plan, so a very large realm may need a longer token lifespan.

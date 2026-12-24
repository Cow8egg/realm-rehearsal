# Realm Rehearsal

Tests who can really do what in an API behind Keycloak, for teams that manage their realm with Terraform.

If the code grants too much, `terraform plan` is clean. Realm Rehearsal sends real tokens to the API and compares the answers with a contract a person wrote. In the [recorded run](docs/recorded-run.md) five over-grants planned clean. The contract caught each one and named the role path.

| Mistake in the realm | Plan | What the API then allowed |
|---|---|---|
| Role added to the realm default role | clean | An account without any role reads the ticket report |
| Role added to a composite role | clean | Agents reopen closed tickets |
| Role assigned to a parent group | clean | Agents delete tickets |
| Full scope allowed on a read-only client | clean | A kiosk login comments, closes, reopens and deletes |
| Role granted to a service account | clean | A viewer closes tickets |
| Mapping removed by hand | **drift** | The operator can no longer close |

```text
agent
  DELETE /tickets/{id} gave 204 absent, expected 403
  token carries delete, which is not declared for agent
    granted: user agent > group /support/agents > parent group /support > ticket-api:delete
    let through: client portal > scope mapping > ticket-api:delete
```

## Check your own realm

You need JDK 21, Maven, a JSON file naming your servers and test callers, and a CSV of expected results. [The guide](docs/your-realm.md) has templates.

```bash
./lab verify --config verify.json --plan   # list every call, send nothing
./lab verify --config verify.json          # GET and HEAD only
```

State-changing probes need `--allow-state-changes` with the API's host name. Secrets come from environment variables or files. `bash examples/keycloak-admin/run.sh` shows it (with Docker) on an API this project did not write: Keycloak's own user administration.

## Turn a live realm into code

```bash
./lab adopt --config shop.json --out shop   # GET requests only
./lab tofu shop plan                        # 98 to import, 0 to add, change or destroy
```

`adopt` writes OpenTofu code for what you own and names what it cannot cover. In the [test](docs/adopt.md), using a read-only account, access stayed identical and no secret left the encrypted state, including ones pasted into descriptions. Plan and state are encrypted, with a passphrase or a Google KMS key behind your `gcloud` login. The Google path is untested live.

## Run the lab

This also needs Terraform 1.11+ and local Docker 28+ with 3 GiB of memory.

```bash
./lab demo        # Docker Compose
./lab demo kind   # disposable Kubernetes cluster, 5 GiB
```

It injects the six mistakes and proves each repair. Every stage sends sixteen callers to six routes. Eight hold tokens the API must refuse: expired, foreign issuer or audience, edited, unsigned or wrongly signed.

## Why the result can be trusted

```mermaid
flowchart LR
  P[Policy, reviewed by people] --> C[contract.csv]
  T[Terraform] -->|configures| K[Keycloak]
  K -->|token| V[Verifier]
  C -->|expected| V
  V -->|probe| A[API]
  A -->|status| V
  A -->|state before and after, read by another caller| V
  K -.->|role paths, only to explain a failure| V
```

- No arrow leads from Terraform to the contract. Generated expectations would agree with every wrong grant.
- A caller and route without an expectation stops the run. So does a role in Keycloak that no caller declares.
- The contract also states the exact change another account must see.
- A forged token counts only if the genuine one works. Tests confirm that each forgery fools a verifier with that flaw.

## Limits

It tests the callers and routes you list and cannot prove that no other path exists. It does not trace authorization policies or custom token mappers. The lab uses plain HTTP, development-mode Keycloak and an in-memory API. Keep it on your own machine.

[Adopting a realm](docs/adopt.md) · [Operating the lab](docs/operations.md) · [CI and secret handling](CI.md)

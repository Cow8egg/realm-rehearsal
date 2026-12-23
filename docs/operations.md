# Operating the lab

## Commands and checks

| Command | Effect |
|---|---|
| `./lab prepare` | Run Java tests, initialize locked providers, fetch images and build the ticket service. |
| `./lab verify` | Start a new realm, apply the baseline and require plan exit 0 and all 96 rows to pass. |
| `./lab drill` | Run the baseline, the drift, five over-grants and every repair: 13 stages. Only the exact deviations and role paths in [faults.json](../faults.json) count as success. |
| `./lab verify --config FILE` | Check servers that already run. See [your-realm.md](your-realm.md). |
| `bash examples/keycloak-admin/run.sh` | Start an unrelated Keycloak and prove the previous command against it. |
| `./lab adopt --config FILE --out DIR` | Turn a live realm into OpenTofu code. See [adopt.md](adopt.md). |
| `./lab tofu DIR plan` or `apply` | Plan or apply that code with encrypted state. |
| `python3 examples/adopt-realm/run.py` | Prove the previous two commands and search for leaked secrets. |
| `./lab demo` | Prepare and run the drill. |
| `./lab --help` | Show usage. Invalid usage exits 2. |
| `bash ci/check.sh` | Run ShellCheck, Bash syntax, Spotless, Checkstyle, javac lint, Javadoc, Compose validation, Terraform formatting and validation, tests, the deployment drill and, without `kind`, both examples. |

Append `kind` to any deployment command, including prepare and the CI script, to select Kubernetes. Prepare again after a source or dependency change. Use a fresh checkout for a new build. After preparation, verify and drill reuse local dependencies. The Bash entry point launches [the Java CLI](../src/main/java/lab/runner/Rehearsal.java). Run `mvn test` for HTTP tests with a local signing-key server and the plan and contract tests without Docker.

Terraform plan exit 0 means no proposed changes, 1 means error and 2 means changes. The Java CLI exits 1 on an unexpected outcome. Build or setup failures propagate their own nonzero code. Neither backend accepts a caller-supplied identity endpoint. Only `verify --config` does, and it shares no state with the lab.

## Changing the surface

Callers, routes and roles live in [surface.json](../surface.json), expectations in [contract.csv](../contract.csv) and injected mistakes in [faults.json](../faults.json). No Java changes are needed. After adding a caller or a route the run stops until the contract has a row for each new combination. After adding a role in Terraform it stops until a caller declares that role. The runner copies only the Terraform module and lock file into its work directory, so Terraform cannot read the contract, and the verifier receives client secrets and two identifiers from Terraform but no grants.

A new fault needs a branch in [main.tf](../terraform/main.tf) under the same name.

## Trust and data

- The runner reads the contract, Terraform module, provider lock and deployment definitions. It generates an unguessable project name and bootstrap credential. Before changing the realm it checks the runtime identity and authenticates with that credential. Treat the local Docker daemon, binaries, repository, dependency cache and operators with host access as trusted.
- Compose uses project labels and loopback port mappings. Kubernetes uses a fresh single-node kind cluster, dedicated kubeconfig, checked node and Pod labels, loopback port forwarding and a ClusterIP service for keys. Only the disposable cluster receives the two Pods. Neither Pod mounts a service account token. The API container runs as UID 10001 with a read-only root filesystem.
- The canonical issuer is `http://127.0.0.1:<published-port>/realms/tickets`. The API matches that exact claim. It retrieves keys through the private `identity:8080` service so the container never has to resolve the host's loopback address. Discovery is checked by the host. A token cannot choose the key source.
- Only the runner and Terraform need administration rights. The bootstrap password enters Keycloak over stdin and temporary shared memory. The provider receives it through its process environment. Avoid debug tracing, environment dumps and process inspection. The API receives neither this password nor service account secrets.
- The [module](../terraform/main.tf) disables full scopes and interactive grants. Client role scope mappings intersect the roles assigned to each account. The declared faults deliberately widen one or both. People use the password grant because the lab has no browser, and their shared password is generated for each run. The [server](../src/main/java/lab/api/Tickets.java) accepts only RS256 tokens with the correct issuer, lifetime and audience. Only `resource_access.ticket-api.roles` can authorize a request. Each unused UUID represents an open ticket. At most 1,024 changed tickets are retained per process. An account other than the one under test, `lead`, reads each ticket before and after the probe.
- During preparation, Maven, Terraform, Docker and OS package tools contact their registries and mirrors. The API image build allows only runtime jars and API classes into its context. Package upgrades at build time mean two image builds may differ. The drill uses local services, a per-run directory under `target/` with mode 0700, and a memory-only Keycloak database. State, plans, credentials and kubeconfig are sensitive. Publish only the sanitized matrix.
- A JWT remains usable until expiry if its signing key is cached. Removing a role does not revoke tokens already issued. Tokens last two minutes, ten seconds for `operator`, and the local verification key cache is configured for one minute. Unknown keys during an outage cannot establish authentication. A cached valid viewer token remains read-only. The [HTTP tests](../src/test/java/lab/api/TicketsTest.java) check this alongside invalid signatures, issuer and expiry.
- Keycloak runs in development mode. The upstream identity image scan reported CVE-2026-91403. Use only disposable data, stay on loopback and review upstream patches before reuse. A kind control plane is privileged infrastructure inside Docker. Losing that node destroys this whole test environment.

## Diagnosis

| Symptom | Check |
|---|---|
| 401 | Confirm a fresh token, correct issuer and audience, clock, signature and reachability of the internal JWKS endpoint. A valid token with only the audit audience should fail. |
| 403 | Authentication succeeded. Compare the required role with the API client roles, service-account assignments and allowed role scopes. Mint a new token after changes. |
| Plan error | Check the pinned provider installation, local port forwarding, readiness and free memory. Exit 1 cannot serve as drift evidence. |
| kind load fails | Use Docker 28+ with native linux/amd64 or linux/arm64 images. The loader exports only the local architecture. Ensure enough disk space for the temporary image archive. |
| Startup timeout | Check Docker memory, free loopback ports and file watcher limits for concurrent kind nodes. Retry from a new invocation after cleanup. |

## Cleanup

The runner uses a shutdown hook and a finally block. If the process is killed abruptly, use only its printed project ID, shaped like `rr-` followed by 24 lowercase hexadecimal digits. Verify it matches a directory under `target/` and no matching lab is running. Set shell variable `id` to that exact ID. Never reuse another cluster's kubeconfig.

For Compose, check the project with `docker ps -a --filter "label=lab.rehearsal.id=$id"`. To remove it run `RUN_ID="$id" ISSUER_PORT=34567 docker compose -p "$id" down -v`. The placeholder port only allows Compose to parse the file during removal.

For Kubernetes, verify `docker inspect --format '{{index .Config.Labels "io.x-k8s.kind.cluster"}}' "$id-control-plane"` returns the exact ID. Run `KUBECONFIG="$PWD/target/$id/config" kind delete cluster --name "$id"` and remove its temporary tag with `docker image rm "realm-rehearsal-identity:$id"`.

After recovery remove only the matching run directory. With no active runs, `mvn clean` removes local build output. Remove `terraform/.terraform` and `docker image rm realm-rehearsal:demo` to drop the provider cache and local app image. Shared base images and Maven dependencies remain cached.

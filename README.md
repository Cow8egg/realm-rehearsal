# Realm Rehearsal

A clean Terraform plan let a read-only viewer close a ticket. In a disposable Keycloak realm, the API returned **204** and a separate GET confirmed **closed**. Here is what each check caught in the [recorded run](docs/compose.md).

| Stage | Plan exit | Operator POST | Viewer POST | Contract |
|---|---:|---|---|---|
| Baseline | 0 | 204 closed | 403 open | Pass |
| Operator mapping removed outside Terraform | 2 | 403 open | 403 open | Fail |
| Mapping restored | 0 | 204 closed | 403 open | Pass |
| Viewer close declared and applied | **0** | 204 closed | **204 closed** | **Fail** |
| Grant reverted | 0 | 204 closed | 403 open | Pass |

## Run both drills

Use Bash on macOS or Linux, JDK 21, Maven 3.9+, Terraform 1.11–1.x, and a local Docker Engine 28+ with Compose v2+ and BuildKit. Allow about 3 GiB of Docker memory. The first run downloads dependencies and builds a local image.

```bash
./lab demo
```

Look for `Viewer overgrant · plan 0` and `viewer | 200/403/open | 200/204/closed | FAIL`, then four passes under `Grant reverted`. Exit 0 requires the exact two failures and full recovery. Any unexpected result fails the command. The runner removes its containers and private state on exit.

For a separate disposable **Kubernetes** run use `./lab demo kind` with kind 0.33, kubectl 1.38 and Docker with at least 5 GiB. Both paths use the same API, Terraform and independent [contract](contract.csv). See the [operator guide](docs/operations.md) for offline reruns, tests, cleanup, trust boundaries and troubleshooting.

## What the two checks prove

```mermaid
flowchart LR
  subgraph Host
    C[contract.csv] --> V[Java verifier]
    V --> T[Terraform]
  end
  subgraph Disposable network
    K[Keycloak]
    A[Ticket API]
    A -->|Public signing keys only| K
  end
  T -->|Admin API via loopback| K
  V -->|Client credentials via loopback| K
  K -->|Short-lived signed JWT| V
  V -->|Bearer token via loopback| A
```

Terraform compares deployed resources with the declarations. Its plan detects the removed operator mapping. The runner checks the saved plan's only change against the operator, API, realm, role and action before applying that exact repair.

The Java verifier compares HTTP responses and observed state with an independently reviewed CSV. Generating expectations from the Terraform grants would make the second defect invisible. Each caller gets a fresh UUID and fresh credentials for each authenticated request. A separate operator read checks initial and final state. A token signed for the audit audience still carries the viewer's role, so accepting it would break the authentication test.

This lab covers four callers and two routes. It cannot prove the absence of other privilege paths. It uses local HTTP, a development identity server and an in-memory ticket store. Keep it on an isolated development machine.

[GitHub Actions, GitLab CI and local security checks](CI.md)

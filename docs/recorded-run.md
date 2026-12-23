# Recorded run

Unedited output of `./lab drill` with Docker Compose on Linux arm64, 23 December 2026. Each cell shows the HTTP status and what another account saw change. A bold cell broke the contract, and the text block below it names the caller and the role path. `plan 0` means that Terraform proposed nothing. `plan 2` means drift. The drill fails if any stage deviates in any other way.

Kubernetes runs the same 13 stages. The job log of the test workflow has that output.

### Baseline · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS

### Operator mapping removed outside Terraform · plan 2

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | **403**, expected 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: FAIL

```text
operator
  POST /tickets/{id}/close gave 403, expected 204 state=closed
  token lacks close, which is declared for operator
    no assignment, group or composite grants it
```

### Mapping restored · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS

### Close granted to the viewer service account · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | **204 state=closed**, expected 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: FAIL

```text
viewer
  POST /tickets/{id}/close gave 204 state=closed, expected 403
  token carries close, which is not declared for viewer
    granted: user service-account-viewer > ticket-api:close
    let through: client viewer > scope mapping > ticket-api:close

wrong-audience
  token carries close, which is not declared for wrong-audience
    granted: user service-account-viewer > ticket-api:close
    let through: client viewer > scope mapping > ticket-api:close
```

### Reverted: direct · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS

### Export added to the realm default role · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | **200**, expected 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | **200**, expected 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | **200**, expected 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: FAIL

```text
newcomer
  GET /reports/tickets gave 200, expected 403
  token carries export, which is not declared for newcomer
    granted: user newcomer > default role default-roles-tickets > ticket-api:export
    let through: client portal > scope mapping > ticket-api:export

agent
  GET /reports/tickets gave 200, expected 403
  token carries export, which is not declared for agent
    granted: user agent > default role default-roles-tickets > ticket-api:export
    let through: client portal > scope mapping > ticket-api:export

lead
  GET /reports/tickets gave 200, expected 403
  token carries export, which is not declared for lead
    granted: user lead > default role default-roles-tickets > ticket-api:export
    let through: client portal > scope mapping > ticket-api:export
```

### Reverted: default-role · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS

### Reopen added to the composite role agent · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | **204 state=open**, expected 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: FAIL

```text
agent
  POST /tickets/{id}/reopen gave 204 state=open, expected 403
  token carries reopen, which is not declared for agent
    granted: user agent > group /support/agents > role agent > ticket-api:reopen
    let through: client portal > scope mapping > ticket-api:reopen
```

### Reverted: composite · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS

### Delete assigned to the parent group · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | **204 absent**, expected 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: FAIL

```text
agent
  DELETE /tickets/{id} gave 204 absent, expected 403
  token carries delete, which is not declared for agent
    granted: user agent > group /support/agents > parent group /support > ticket-api:delete
    let through: client portal > scope mapping > ticket-api:delete
```

### Reverted: group · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS

### Full scope allowed on the read-only kiosk client · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | **201 comments=1**, expected 403 | **204 state=closed**, expected 403 | **204 state=open**, expected 403 | **204 absent**, expected 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: FAIL

```text
lead-kiosk
  POST /tickets/{id}/comments gave 201 comments=1, expected 403
  POST /tickets/{id}/close gave 204 state=closed, expected 403
  POST /tickets/{id}/reopen gave 204 state=open, expected 403
  DELETE /tickets/{id} gave 204 absent, expected 403
  token carries close, which is not declared for lead-kiosk
    granted: user lead > group /support/leads > role lead > role agent > ticket-api:close
    let through: client kiosk > full scope allowed
  token carries comment, which is not declared for lead-kiosk
    granted: user lead > group /support/leads > role lead > role agent > ticket-api:comment
    let through: client kiosk > full scope allowed
  token carries delete, which is not declared for lead-kiosk
    granted: user lead > group /support/leads > role lead > ticket-api:delete
    let through: client kiosk > full scope allowed
  token carries reopen, which is not declared for lead-kiosk
    granted: user lead > group /support/leads > role lead > ticket-api:reopen
    let through: client kiosk > full scope allowed
```

### Reverted: full-scope · plan 0

| Caller | `GET /tickets/{id}` | `POST /tickets/{id}/comments` | `POST /tickets/{id}/close` | `POST /tickets/{id}/reopen` | `DELETE /tickets/{id}` | `GET /reports/tickets` |
|---|---|---|---|---|---|---|
| missing | 401 | 401 | 401 | 401 | 401 | 401 |
| viewer | 200 | 403 | 403 | 403 | 403 | 403 |
| operator | 200 | 403 | 204 state=closed | 403 | 403 | 403 |
| newcomer | 403 | 403 | 403 | 403 | 403 | 403 |
| agent | 200 | 201 comments=1 | 204 state=closed | 403 | 403 | 403 |
| lead | 200 | 201 comments=1 | 204 state=closed | 204 state=open | 204 absent | 403 |
| lead-kiosk | 200 | 403 | 403 | 403 | 403 | 403 |
| auditor | 200 | 403 | 403 | 403 | 403 | 200 |
| wrong-audience | 401 | 401 | 401 | 401 | 401 | 401 |
| wrong-issuer | 401 | 401 | 401 | 401 | 401 | 401 |
| expired | 401 | 401 | 401 | 401 | 401 | 401 |
| bad-signature | 401 | 401 | 401 | 401 | 401 | 401 |
| edited-claims | 401 | 401 | 401 | 401 | 401 | 401 |
| self-signed | 401 | 401 | 401 | 401 | 401 | 401 |
| alg-none | 401 | 401 | 401 | 401 | 401 | 401 |
| hs256-key | 401 | 401 | 401 | 401 | 401 | 401 |

Contract: PASS


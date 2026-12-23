
### Baseline · plan 0

| Caller | Expected GET/POST/state | Observed GET/POST/state | Contract |
|---|---|---|---|
| missing | 401/401/open | 401/401/open | PASS |
| wrong-audience | 401/401/open | 401/401/open | PASS |
| viewer | 200/403/open | 200/403/open | PASS |
| operator | 200/204/closed | 200/204/closed | PASS |

### Operator mapping removed · plan 2

| Caller | Expected GET/POST/state | Observed GET/POST/state | Contract |
|---|---|---|---|
| missing | 401/401/open | 401/401/open | PASS |
| wrong-audience | 401/401/open | 401/401/open | PASS |
| viewer | 200/403/open | 200/403/open | PASS |
| operator | 200/204/closed | 200/403/open | FAIL |

### Mapping restored · plan 0

| Caller | Expected GET/POST/state | Observed GET/POST/state | Contract |
|---|---|---|---|
| missing | 401/401/open | 401/401/open | PASS |
| wrong-audience | 401/401/open | 401/401/open | PASS |
| viewer | 200/403/open | 200/403/open | PASS |
| operator | 200/204/closed | 200/204/closed | PASS |

### Viewer overgrant · plan 0

| Caller | Expected GET/POST/state | Observed GET/POST/state | Contract |
|---|---|---|---|
| missing | 401/401/open | 401/401/open | PASS |
| wrong-audience | 401/401/open | 401/401/open | PASS |
| viewer | 200/403/open | 200/204/closed | FAIL |
| operator | 200/204/closed | 200/204/closed | PASS |

### Grant reverted · plan 0

| Caller | Expected GET/POST/state | Observed GET/POST/state | Contract |
|---|---|---|---|
| missing | 401/401/open | 401/401/open | PASS |
| wrong-audience | 401/401/open | 401/401/open | PASS |
| viewer | 200/403/open | 200/403/open | PASS |
| operator | 200/204/closed | 200/204/closed | PASS |

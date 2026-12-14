# Reviewing mutation results

Run `npm run test:mutation` from the repository root. Open
`mutation/index.html` to inspect the changed expression and its covering tests.
Use the file and expression to compare runs. Numeric mutant IDs move when
source code changes.

The initial full-source run detected 66.85% of 2,130 mutations, including
36 timeouts. When comparing results, report timeouts separately from kills.
The number of mutations also changes when the implementation is simplified.

## Remaining test gaps

Five survivors still need a reproducible input. We keep them visible in
Stryker and separate from the equivalent mutations below.

- Four mutations treat any rejection as an interruption during parsing,
  preflight, issuer revalidation or signature verification. The tests exercise
  cancellation and ordinary error results. We have yet to reproduce an
  unexpected rejection of these operations through the public API.
- One removes the final deadline check after constructing the verified email.
  This synchronous step has no caller callback between the two checks.

Revisit these cases when changing the corresponding callbacks, schemas or
scheduling. Prefer a reproducible input over counting clock or property reads.
For example, the issuer comparison tests revoke a nested extension after
preflight reads it. The DNS deadline test advances a controlled clock as the
TXT response is processed, so a slow machine cannot cause an unrelated test
failure during preflight.

## Equivalent mutations

The other 15 reviewed survivors preserve behaviour under the current input
constraints.

- Hashing a string directly or converting it to a UTF-8 buffer produces the same bytes (2).
- Preflight builds validated outputs and constrains the signing algorithm before JOSE verification (3).
- The interruption sentinel's properties are unread (2). Registration cleanup only runs with a signal (1). A native caller abort sets the signal before the cached interruption is checked (1).
- Issuer verification already validates the output components, URL targets and signing algorithm (3). The outer operation handles aborts during JSON parsing (1).
- In `safeHttpsUrl`, passing `undefined` to the URL constructor reaches the catch block, and an empty catch falls through to the same `undefined` result (2).

Mutations without coverage are a separate category. These include defensive
schema failures and unexpected rejection handlers. Reassess them when the
validation rules or dependencies change.

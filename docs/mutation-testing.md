# Reviewing mutation results

Run `npm run test:mutation` from the repository root. Open
`mutation/index.html` to inspect the changed expression and its covering tests.
Use the file and expression to compare runs. Numeric mutant IDs move when
source code changes.

The initial full-source run detected 66.85% of 2,130 mutations, including
36 timeouts. When comparing results, report timeouts separately from kills.
The number of mutations also changes when the implementation is simplified.

## Accepted gaps

We accept the following 11 surviving mutations for this change. They remain
test gaps. None is excluded from future runs or counted as equivalent.

| Location                                                                      | Count | Why we retained the code                                                                                                                                                                              |
| ----------------------------------------------------------------------------- | ----: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Controlled parsing, preflight, issuer revalidation and signature verification |     4 | The tests exercise interruption and normal error results. An unexpected rejection would reach a separate cause handler. No supported input reproduced that rejection.                                 |
| Issuer comparison                                                             |     2 | A malformed nested extension fails preflight before the second comparison. Keep the comparison failure and its diagnostic in case that boundary changes.                                              |
| Issuer output, DNS completion, issuer completion and final email construction |     5 | These checks catch cancellation or deadline expiry between stages. Two mutations affect the same DNS check. Tests exercise cancellation during operations, but do not isolate every gap between them. |

Revisit these cases when changing the corresponding callbacks, schemas or
scheduling. Prefer a reproducible public input over a test that depends on
a precise number of clock or property reads. For example, a caller can
register an earlier abort listener that stops event propagation. The
request-control regression test checks that the operation still observes the
aborted signal at settlement.

## Equivalent mutations

The remaining 14 reviewed survivors preserve behaviour under the current
input constraints.

- Hashing a string directly or converting it to a UTF-8 buffer produces the same bytes (2).
- Preflight builds validated outputs and constrains the signing algorithm before JOSE verification (3).
- The interruption sentinel's properties are unread, and registration cleanup only runs with a signal (4 including the check below).
  The cached interruption is only set by caller abort. For a native abort,
  the preceding signal check already returns `"aborted"` before the cached
  value is read.
- Issuer verification already validates the output components, URL targets and signing algorithm. Invalid URL construction is caught, and the outer operation handles aborts during JSON parsing (5).

Mutations without coverage are a separate category. They include defensive
exception paths and default DNS wrappers where the runner cannot attribute
child-process coverage. Reassess them when dependencies or test runners change.

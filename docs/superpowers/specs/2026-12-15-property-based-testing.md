# Property based testing for verification invariants

Status: adopted across the runtime library.

## Recommendation and rationale

Use a small set of `fast-check` properties alongside the existing example tests.
The useful change is generating combinations of valid and invalid inputs while
checking an explicit invariant. Shrinking makes a failing combination easier to
turn into a permanent regression test. Do not replace the named protocol cases.

This library has a particularly useful contract: local rejection precedes network
access, and each failed verification stage prevents later requests. Generated
tests should assert error code, stage and request traces as well as success or
failure. Successful holder-key preflight must never establish issuer trust.

The existing tests already exercise address range endpoints, timing boundaries,
hostile getters, cancellation and many protocol errors. Property testing adds
breadth across combinations and future changes; it does not by itself prove
security, protocol compliance or coverage of unreachable defensive branches.

## Investigation priorities

The initial investigation ranked these opportunities. The implementation below
now covers each runtime module with a bounded property; the broader generators
and exhaustive scheduling work listed here remain possible extensions.

| Priority | Target                           | Property and generator                                                                                                                                                                                                                 | Independent evidence                                                                                                                      |
| -------- | -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| First    | `network-safety.ts`              | Generate IPv4 octets and IPv6 spellings; IPv4-mapped and NAT64 representations obey the embedded IPv4 policy. Insert one private address into a valid list of at most 19 records: the resulting list must fail regardless of position. | Keep explicit permitted and blocked ranges, exceptions and boundary examples; consistency alone could preserve a shared policy bug.       |
| First    | `validate-expected-values.ts`    | Generate maximum age, tolerance and both issued-at values around acceptance boundaries. Equality is accepted; values outside the window return the appropriate time error at `expected-values`.                                        | Derive expectations from the documented time window and specification, not a copy of the helper's branches.                               |
| First    | `verify-token.ts`                | Generate schema-valid email, nonce and disclosure choices with shared signed-token fixtures. Valid tokens succeed with stubbed DNS and HTTP; a different expected nonce returns `NONCE_MISMATCH` with no network requests.             | Pair every rejection family with a valid control. Later extend to failed DNS preventing metadata and failed metadata preventing JWKS.     |
| Next     | `parse-token.ts`                 | Generate bounded unknown JSON and UTF-16 inputs for Result containment; separately generate valid compact tokens and targeted disclosure/segment corruptions.                                                                          | Mostly malformed random strings only exercise early rejection. Valid signed seeds are necessary to reach deeper paths.                    |
| Next     | `verify-dns-delegation.ts`       | Generate partitions of one valid TXT value into chunks: joining chunks preserves delegation. Two separate records remain ambiguous even if identical.                                                                                  | Compare joined content, not record order or a second invocation of the same parser.                                                       |
| Next     | `jwk.ts` and issuer verification | Generate key-set permutations, irrelevant keys and algorithm/key-family combinations around shared fixtures.                                                                                                                           | Assert key selection is unchanged where unambiguous; preserve rejection of ambiguous and incompatible keys. Do not reimplement JOSE.      |
| Later    | `request-control.ts`             | Generate sequences of resolve, reject, abort and deadline events against a small operation model.                                                                                                                                      | Use controlled promises and clocks, bounded watchdogs and explicit cleanup; random wall-clock delays do not give reproducible scheduling. |

## Integration choices

`fast-check` is used because it supplies TypeScript generators, async
properties, shrinking and replay, and works inside the existing `node:test`
runner. Version 4.x supports the project's Node 20 runtime and TypeScript setup;
verify both supported runtimes when adopting it. The investigation uses 4.11.0.
The main documentation currently advertises a 5.x preview, so API choices should
follow the installed stable version's declarations and documentation.

The suite uses it as a development dependency within the
`test/*.test.ts` files. Existing compilation, test, coverage and Stryker discovery
already select those files; no replacement runner or workflow is needed.
Use 1,000 runs for inexpensive properties, 100 signed integration cases and
200 modeled request-control sequences, with
explicit examples preserving important input combinations.

Use explicit reproducible seeds for ordinary CI and especially Stryker's test
discovery and mutant runs. Support `PBT_SEED` for exploratory local runs and `PBT_PATH` for replaying
a single property selected by its test name.
Record seed, shrink path, package version and source revision when a failure
occurs; preserve the minimal counterexample as a named regression. Varying seeds
can be a later scheduled exploration, rather than making mutation attribution
depend on different random inputs on each invocation.

Construct valid data directly rather than filtering mostly invalid random data.
Bound lengths, nesting and key generation cost. Reset fixtures per generated
case; fixed clocks and deterministic generator inputs make replay reliable.
Signature key randomness is acceptable only where results do not depend on the
particular key bytes. Keep network access stubbed and avoid snapshotting messages.

## Validation

Keep the pilot understandable, with ordinary suite overhead
within roughly one second locally, reproducible failures from seed/path, and
sensitivity to deliberately broken behavior without timing flakiness. Run `npm test`,
`npm run check`, coverage and focused mutation checks for changed source targets
before a PR. Compare equivalent mutations, unresolved survivors and
NoCoverage separately; do not count timeouts as additional kills.

Run coverage and mutation checks sequentially: both put substantial load on
the test runner, and concurrent runs can invalidate watchdog observations.

Handwritten generated loops would avoid a dependency but require maintaining
shrinking and replay. General fuzzing is better suited to sustained malformed
input exploration than to these small, structured invariants. A state-machine
framework or a wholesale rewrite of existing examples adds cost before the
initial properties establish their value.

## Consolidation decisions

The pilot replaces the four end-to-end disclosure/kid combinations with one
property that retains all four as explicit examples and also generates email
and nonce values. Each valid case has a nonce-mismatch counterpart that must
stop before TXT, address resolution and HTTP access.

Three custom timing rejection cases become one generated-window property,
checking each JWT separately. The named default boundary tests, custom-option
output test and token-specific diagnostics remain. Two IPv6 representation and
deduplication examples become one spelling property; mapped-address checks and
mixed-list rejection also become properties. Independent IP range endpoints,
malformed inputs, trust-order checks and cancellation regressions remain.

The initial pilot reduced the suite by six named cases while expanding its input coverage.
A fixed seed and explicit examples make these replacements repeatable during
mutation testing. Pure properties use 1,000 trials; signed verification uses
100 to bound cryptographic work. These generators are scoped to the supported
invariants rather than arbitrary token fuzzing or cancellation scheduling.

## Expansion across the library

The pilot is extended with the following properties. These are additions to
the independent known-answer vectors, policy matrices and regression examples.

| Modules                         | Invariant                                                                                                                                             |                        Runs |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------: |
| `hash.ts`                       | Generated UTF-16 text has the same digest as its UTF-8 bytes; binary data and SHA aliases agree with the standard crypto API.                         |                       1,000 |
| `security-text.ts`              | All bounded UTF-16 strings follow the ASCII control/whitespace policy, including lone surrogates.                                                     |                       1,000 |
| `result.ts`                     | JSON-compatible error causes have stable serialization; Error messages are preserved verbatim.                                                        |                       1,000 |
| `jwk.ts`                        | Projection preserves generated public material and optional policy, drops unrelated extensions and leaves input unchanged.                            |                       1,000 |
| `schemas.ts`                    | Public-key extensions survive validation, while any generated private parameter is rejected with its field path.                                      |                       1,000 |
| `parse-token.ts`                | Generated signed claims and disclosures round-trip exactly; bounded unknown inputs return Results and corrupted compact segments return parse errors. | 100 signed; 1,000 malformed |
| `preflight-key-binding.ts`      | Fresh signatures bind generated nonces; corrupt signatures and correctly signed incorrect hashes return their distinct key-binding errors.            |                         100 |
| `verify-dns-delegation.ts`      | Arbitrary chunk boundaries preserve one delegation; two separate records remain ambiguous.                                                            |                         100 |
| `verify-issuer-signature.ts`    | Key-set permutations preserve verification with and without `kid`; removing the real signing key rejects the signature.                               |                         100 |
| `request-control.ts`            | Generated bursts and later events follow a settlement/interruption model, release timers/listeners, and preserve the final result.                    |                         200 |
| `verified-email.ts`, `index.ts` | Verification through the public barrel preserves generated signed extension claims in the final verified output.                                      |   Existing 100 signed cases |

Shared arbitraries bound UTF-16 strings to 120 code units, JSON to depth three,
DNS labels to 20 ASCII letters and structural key coordinates to 64 bytes.
Structural schema generators deliberately do not generate signing keys; crypto
properties use the shared real token fixtures. Compare extension values after
JSON serialization because token claims travel through JSON, including number
normalization. Fixed vectors remain independent checks on these relations.

The request model delivers a generated prefix of resolve, reject, abort and
deadline events before observing settlement, then delivers the remaining events
after cleanup. Abort wins over an observable deadline; either interruption wins
over a settlement in the same burst. Otherwise the first settlement wins. A
controlled clock and recorded timers avoid random sleeps. This is a bounded
event model, not exhaustive exploration of JavaScript scheduling. Real watchdogs
bound broken operations; cleanup runs even when a generated assertion fails.

Two fixed parser-success cases and one fixed DNS chunk-success case are subsumed
by the expanded properties, with their input shapes retained as explicit
examples. No additional cancellation, trust-order or protocol rejection
regressions are removed. The complete set contains sixteen properties across
the runtime modules; compile-time public-type tests remain example based.

## References

- [fast-check installation, runner integration and shrinking](https://fast-check.dev/docs/get-started/)
- [Published stable package and compatibility table](https://www.npmjs.com/package/fast-check)
- [Runner parameters, including seed and path](https://fast-check.dev/api-reference/interfaces/Parameters.html)
- [Advanced testing approaches](https://fast-check.dev/docs/advanced)
- [Project verification order](../../../README.md#verification-order)
- [Project mutation review guidance](../../mutation-testing.md)

Investigation scripts, measurements and the detailed report remain local under
`mutation/property-based-investigation/`, following the repository's policy for
agent reports and generated results.

## Async property reporting

The public verification property lives in `test/verify-token.property.test.ts`,
with DNS and HTTP setup shared through `test/helpers/verification-fixture.ts`.
The ordinary trust-order test also bounds verification with the shared watchdog.
An empty-race mutation can otherwise leave that operation pending after a
property already failed. The TAP parser waits for a following record or stream
end before finalizing the failure, so a pending next test can turn a real
assertion failure into a mutation timeout. Isolating the async property and
bounding the trust-order operation lets Stryker record a kill. This preserves
normal fast-check shrinking, input budgets and the actual assertions.

The existing one-millisecond DNS timeout regression holds its controlled clock
until the resolver starts, then advances past the deadline. This preserves the
pending-lookup timeout assertions while preventing CPU load from consuming the
budget before the callback runs. The real timer and fixture watchdog still
bound the operation; no timing assertion is weakened.

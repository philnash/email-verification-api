# Property based testing for verification invariants

Status: adopted pilot for address safety, timing windows and generated claims.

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

## Initial scope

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

The pilot adds it as a development dependency within the existing
`test/*.test.ts` files. Existing compilation, test, coverage and Stryker discovery
already select those files; no replacement runner or workflow is needed.
Use 1,000 runs for pure properties and 100 signed integration cases, with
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

## Validation and future expansion

Keep the pilot understandable, with ordinary suite overhead
within roughly one second locally, reproducible failures from seed/path, and
sensitivity to deliberately broken behavior without timing flakiness. Run `npm test`,
`npm run check`, coverage and focused mutation checks for changed source targets
before a pilot PR. Compare equivalent mutations, unresolved survivors and
NoCoverage separately; do not count timeouts as additional kills.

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

This reduces the suite by six named cases while expanding its input coverage.
A fixed seed and explicit examples make these replacements repeatable during
mutation testing. Pure properties use 1,000 trials; signed verification uses
100 to bound cryptographic work. These generators are scoped to the supported
invariants rather than arbitrary token fuzzing or cancellation scheduling.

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

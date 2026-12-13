# Preflight Key Binding Design

## Goal

Make `verifyEmailToken()` reject every failure that can be determined from the
caller's input and token presentation before it performs DNS or HTTP requests.
Keep the `verifyEmailToken(input): Promise<Result<VerifiedEmail>>` API stable.

The package is pre-v1. The exported stage APIs may change to express the new
order clearly rather than preserving the current staged-token shapes.

## Verification Order

`verifyEmailToken()` will use this order:

1. validate and normalize the public input;
2. parse the exact EVT+KB presentation and disclosures;
3. validate the expected email, nonce, audience, and issued-at times;
4. preflight the key binding using the key claimed by the EVT;
5. verify DNS delegation;
6. fetch and validate issuer metadata;
7. fetch and validate the issuer JWKS;
8. authenticate the exact EVT signature; and
9. return the preflighted values as `VerifiedEmail`.

The first network operation is the DNS TXT lookup in step 5. No invalid issuer
hostname, unsupported or malformed holder key, invalid KB-JWT signature,
`sd_hash` mismatch, invalid result audience, or invalid result shape reaches
that lookup.

Failures that require external information necessarily remain after network
access starts. These include DNS response failures, unsafe resolved addresses,
metadata and JWKS response failures, issuer-advertised algorithm rejection,
and EVT signature failure. Cancellation and timeout can also occur at any later
checkpoint.

## Trust Model

Key-binding preflight uses `cnf.jwk` from an EVT that has been parsed but has
not yet been authenticated. A successful preflight proves only this conditional
statement:

> If the issuer later authenticates this exact EVT, then this exact KB-JWT was
> signed by the corresponding holder key and is bound to this exact EVT
> presentation.

Preflight does not authenticate the email, issuer, claims, or holder key. The
preflight result must not be exposed as `VerifiedEmail` and must not be
described as an authenticated identity. DNS delegation and issuer signature
verification must authenticate the exact token presentation used by preflight
before `verifyEmailToken()` returns success.

This ordering follows the draft-02 token-verification model: validate the
KB-JWT, verify the EVT, and accept only when the KB-JWT signature is bound to
the key carried by the authenticated EVT.

## Public API

The primary API remains unchanged:

```ts
export async function verifyEmailToken(
  input: VerifyEmailTokenInput,
): Promise<Result<VerifiedEmail>>;
```

Replace the current final `verifyKeyBinding()` stage with a pre-network stage:

```ts
export async function preflightKeyBinding(
  input: unknown,
): Promise<Result<KeyBindingPreflightToken>>;
```

Remove these pre-v1 exports:

- `verifyKeyBinding`;
- `KeyBindingVerifiedTokenSchema`; and
- `KeyBindingVerifiedToken`.

Add these exports:

- `preflightKeyBinding`;
- `KeyBindingPreflightTokenSchema`; and
- `KeyBindingPreflightToken`.

The remaining public stages keep their names but accept the newly ordered
predecessor types:

```ts
verifyDnsDelegation({
  token: KeyBindingPreflightToken,
  resolveTxt?,
  signal?,
  timeoutMs?,
}): Promise<Result<DnsVerifiedToken>>;

verifyIssuerSignature({
  token: DnsVerifiedToken,
  fetch?,
  resolveHost?,
  signal?,
  resolveHostTimeoutMs?,
  metadataFetchTimeoutMs?,
  jwksFetchTimeoutMs?,
}): Promise<Result<IssuerVerifiedToken>>;
```

No deprecated compatibility alias is added. Retaining `verifyKeyBinding()` as
a wrapper would preserve the obsolete order and make the pre-v1 API harder to
explain.

## Staged Token Shapes

Add the preflight token between expected-value validation and DNS verification:

```ts
export const KeyBindingPreflightTokenSchema = z.object({
  token: ExpectedValuesValidatedTokenSchema,
  issuer: nonempty,
});
```

`issuer` is the canonical hostname derived locally from the EVT `iss` claim.
The schema deliberately does not contain a `VerifiedEmail` value or an
authentication flag.

Change the later nesting to:

```ts
export const DnsVerifiedTokenSchema = z.object({
  token: KeyBindingPreflightTokenSchema,
  issuer: nonempty,
});

export const IssuerVerifiedTokenSchema = z.object({
  token: DnsVerifiedTokenSchema,
  metadata: IssuerMetadataSchema,
});
```

The duplicated issuer values in `DnsVerifiedToken` must be identical. The
inner issuer is the canonical locally claimed issuer. The outer issuer is the
issuer authenticated by DNS delegation.

## Key-Binding Preflight

Move the local work from `verify-key-binding.ts` into a focused
`preflight-key-binding.ts` module. The public boundary will:

1. validate `ExpectedValuesValidatedTokenSchema` input;
2. reparse the exact compact presentation;
3. reproduce expected-value validation using the saved email, audience, time,
   maximum age, and clock tolerance;
4. compare the reconstructed value with the supplied staged value;
5. canonicalize the EVT issuer and reject a hostname that is unsafe for
   network access;
6. apply the existing KB-JWT algorithm and `cnf.jwk` compatibility rules;
7. import the claimed public JWK and verify the KB-JWT signature;
8. hash the exact EVT presentation and compare it with `sd_hash`;
9. construct and validate the prospective `VerifiedEmail` shape; and
10. return `KeyBindingPreflightToken` containing the reconstructed predecessor
    and canonical claimed issuer.

The prospective result is validated but not returned. This moves schema errors
ahead of network access without representing untrusted claims as verified.

The module retains the existing `key-binding` error stage and these codes:

- `INVALID_INPUT` for invalid staged input or inconsistent exact-presentation
  state;
- `KB_SIGNATURE_INVALID` for algorithm, JWK import, or signature failure; and
- `SD_HASH_MISMATCH` for presentation-hash failure.

## DNS and Issuer Stages

`verifyDnsDelegation()` will derive the email domain from
`preflight.token.email`, query its TXT record, and compare the delegated issuer
with `preflight.issuer`. It will no longer discover that the claimed issuer is
malformed after starting DNS because preflight has already canonicalized it.

The public `verifyIssuerSignature()` boundary must defend against malformed or
internally inconsistent exported staged values. Before resolving a hostname or
fetching metadata, it will reconstruct the locally checkable predecessor state
from the exact presentation, rerun key-binding preflight, and compare the
result with the supplied `DnsVerifiedToken`. As with the current structurally
typed staged API, it cannot prove that an external caller actually performed a
prior DNS lookup; only `verifyEmailToken()` owns and guarantees the complete
pipeline.

`verifyEmailToken()` does not need that duplicate work. It already owns the
in-process values returned by each preceding stage, and injected network
callbacks receive only hostnames, URLs, request options, and DNS records. An
internal issuer-verification entry point will therefore accept the trusted
in-process `DnsVerifiedToken` plus the shared request-control object and start
with metadata target resolution. The public wrapper performs staged-input
revalidation before calling the same network core.

This separation provides both properties:

- the main function performs each local cryptographic operation once, before
  any network request; and
- direct stage callers cannot use malformed or locally inconsistent staged
  objects to reach issuer network requests without local revalidation.

## Finalization

After EVT signature verification, `verifyEmailToken()` constructs
`VerifiedEmail` from the exact preflighted token:

```ts
{
  email: parsed.evt.claims.email,
  issuer: dnsVerified.issuer,
  audience: preflight.token.audience,
  issuedAt: {
    evt: parsed.evt.claims.iat,
    keyBinding: parsed.kb.claims.iat,
  },
  claims: parsed.evt.claims,
}
```

Preflight has already validated this shape. Finalization is a pure internal
projection and does not introduce a new public stage or a post-network
user-data failure.

The final interruption checkpoint remains. If cancellation or the overall
deadline becomes observable after issuer authentication, the function returns
the existing `REQUEST_ABORTED` or `REQUEST_TIMEOUT` error rather than success.

## Error Precedence

The set of error stages and codes remains unchanged. Their precedence changes
where local key-binding failure competes with an external failure:

- `KB_SIGNATURE_INVALID` and `SD_HASH_MISMATCH` now precede every DNS and HTTP
  failure;
- locally invalid issuer values return a `key-binding` `INVALID_INPUT` before
  DNS rather than an issuer-related error during a later stage;
- DNS errors still precede metadata and JWKS errors; and
- issuer errors retain their current metadata-before-JWKS order.

Applications must use `stage` and `code`, not depend on the old ordering when a
single presentation contains multiple independent faults. This is an accepted
pre-v1 behavior change.

## Cancellation and Timeouts

The existing request-control design remains in place. Key-binding preflight is
wrapped by `runControlledOperation()` so cancellation or the overall deadline
that becomes observable during asynchronous parsing, hashing, key import, or
signature verification is reported at the next checkpoint.

Per-operation network timeouts retain their current meanings. There is no new
preflight-specific timeout because preflight performs no external operation.

## Files

- Create `src/preflight-key-binding.ts` for local key-binding proof and
  prospective-result validation.
- Remove `src/verify-key-binding.ts` after its reusable local logic has moved.
- Add `src/verified-email.ts` for the internal pure final projection.
- Modify `src/schemas.ts` for the new staged token shapes.
- Modify `src/verify-dns-delegation.ts` for the new predecessor type.
- Modify `src/verify-issuer-signature.ts` to separate public staged-input
  revalidation from the network core.
- Modify `src/verify-token.ts` for the new orchestration order.
- Modify `src/index.ts` for the intentional pre-v1 export changes.
- Replace `test/verify-key-binding.test.ts` with
  `test/preflight-key-binding.test.ts`.
- Update DNS, issuer, orchestrator, public-type, and documentation tests.
- Update `README.md` and `CHANGELOG.md` with the new order and migration note.

No runtime dependency is added. The package keeps exactly `@sd-jwt/core`,
`jose`, and `zod` as runtime dependencies.

## Tests

Focused tests will prove that:

- direct and selectively disclosed valid presentations pass preflight;
- malformed or incompatible holder keys fail preflight;
- invalid KB-JWT signatures fail preflight;
- invalid `sd_hash` values fail preflight;
- locally invalid issuer values fail before DNS;
- mutated or fabricated public staged inputs are rejected before their stage's
  network operation;
- every key-binding error makes zero DNS, hostname-resolution, metadata, and
  JWKS calls through `verifyEmailToken()`;
- a presentation with both key-binding and DNS or issuer faults returns the
  key-binding failure;
- valid verification still calls DNS, metadata resolution/fetch, and JWKS
  resolution/fetch in the existing order;
- cancellation checkpoints still prevent subsequent work; and
- the public runtime exports and TypeScript types match the new pre-v1 API.

Run the complete `npm run check` pipeline after the focused tests pass.

## Documentation and Migration

The README verification-order section will describe preflight before DNS and
state that the claimed holder key is not trusted until the EVT signature
authenticates the exact presentation.

The changelog will identify the staged API break:

```text
`verifyKeyBinding`, `KeyBindingVerifiedTokenSchema`, and
`KeyBindingVerifiedToken` were replaced by `preflightKeyBinding`,
`KeyBindingPreflightTokenSchema`, and `KeyBindingPreflightToken`.
`verifyEmailToken()` is unchanged.
```

The documentation will continue to recommend `verifyEmailToken()` as the
application entry point. Exported stages are advanced building blocks whose
ordering and token shapes may change again before v1.

## Non-Goals

- Do not change `verifyEmailToken()` input or successful output.
- Do not add caching or parallel network requests.
- Do not weaken DNS, redirect, hostname-resolution, or response-URL checks.
- Do not report any preflight value as authenticated before EVT verification.
- Do not add token or response size limits in this change.
- Do not change draft-02 algorithm, metadata issuer, or byte-for-byte email
  compatibility separately from the operation-order work.

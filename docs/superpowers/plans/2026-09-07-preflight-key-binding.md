# Preflight Key Binding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `verifyEmailToken()` complete every user-data-dependent local check before DNS or HTTP while preserving its public input and output API.

**Architecture:** First add and verify the key-binding preflight primitive without changing the active pipeline. Then atomically retype the exported stages, move preflight before DNS, separate direct-stage revalidation from the issuer network core, and replace the post-network key-binding stage with a pure authenticated-result projection.

**Tech Stack:** TypeScript 6, Node.js 20+, Zod 4, `@sd-jwt/core` 0.20, `jose` 6, `node:test`.

## Global Constraints

- Keep `verifyEmailToken(input): Promise<Result<VerifiedEmail>>` unchanged.
- Perform every user-data-dependent local check before the first DNS or HTTP request in `verifyEmailToken()`.
- Treat key-binding preflight as conditional proof against the unauthenticated `cnf.jwk`; do not expose it as verified identity data.
- Authenticate the exact EVT presentation used by preflight before returning `VerifiedEmail`.
- Intentionally replace the pre-v1 `verifyKeyBinding`, `KeyBindingVerifiedTokenSchema`, and `KeyBindingVerifiedToken` exports without a deprecated alias.
- Preserve the existing `key-binding` stage and `INVALID_INPUT`, `KB_SIGNATURE_INVALID`, and `SD_HASH_MISMATCH` codes.
- Preserve current holder-algorithm compatibility behavior; do not fold other draft-02 compatibility changes into this work.
- Preserve every DNS, hostname-resolution, redirect, response-URL, metadata, JWKS, cancellation, and timeout safeguard.
- Do not add caching, parallel network requests, token-size limits, response-size limits, or runtime dependencies.
- Keep exactly `@sd-jwt/core`, `jose`, and `zod` as runtime dependencies.

---

## File Structure

- Create `src/preflight-key-binding.ts`: reconstruct the exact local presentation, verify the KB proof against the claimed holder key, validate the prospective result, and return the preflight stage token.
- Remove `src/verify-key-binding.ts` when the pipeline switches to preflight.
- Create `src/verified-email.ts`: pure internal projection from an authenticated issuer-stage value to `VerifiedEmail`.
- Modify `src/schemas.ts`: add the preflight schema, then replace the final key-binding schema and thread preflight through DNS and issuer tokens.
- Modify `src/verify-dns-delegation.ts`: accept a key-binding preflight token and use its locally canonical issuer.
- Modify `src/verify-issuer-signature.ts`: revalidate direct public stage inputs before network access while giving the orchestrator a nonduplicating internal network core.
- Modify `src/verify-token.ts`: run preflight before DNS and use pure finalization after issuer authentication.
- Modify `src/index.ts`: publish the intentional pre-v1 staged API replacement.
- Create `test/preflight-key-binding.test.ts` and remove `test/verify-key-binding.test.ts` after its relevant cases have moved.
- Modify `test/verify-dns-delegation.test.ts`, `test/verify-issuer-signature.test.ts`, `test/verify-token.test.ts`, and `test/public-types.test.ts` for the new typed chain and failure order.
- Modify `README.md` and `CHANGELOG.md`: document the new order, trust qualification, and staged-API migration.

### Task 1: Add and verify the key-binding preflight primitive

**Files:**
- Create: `src/preflight-key-binding.ts`
- Modify: `src/schemas.ts:205-275`
- Modify: `src/index.ts:15-67`
- Create: `test/preflight-key-binding.test.ts`
- Modify: `test/public-types.test.ts:1-115`

**Interfaces:**
- Consumes: `ExpectedValuesValidatedTokenSchema` and `ExpectedValuesValidatedToken`.
- Produces: `KeyBindingPreflightTokenSchema = z.object({ token: ExpectedValuesValidatedTokenSchema, issuer: nonempty })`.
- Produces: `type KeyBindingPreflightToken = z.infer<typeof KeyBindingPreflightTokenSchema>`.
- Produces: `preflightKeyBinding(input: unknown): Promise<Result<KeyBindingPreflightToken>>`.
- Temporarily preserves the old final key-binding exports so this additive commit compiles before Task 2 changes the complete pipeline.

- [ ] **Step 1: Write the failing preflight tests**

Create `test/preflight-key-binding.test.ts` with the existing token fixture and
this predecessor helper:

```ts
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generateKeyPair } from "jose";
import { parseToken } from "../src/parse-token.js";
import { preflightKeyBinding } from "../src/preflight-key-binding.js";
import type { Result, VerificationErrorCode } from "../src/result.js";
import type {
  ExpectedValuesValidatedToken,
  PublicJwk,
} from "../src/schemas.js";
import { validateExpectedValues } from "../src/validate-expected-values.js";
import { createTokenFixture } from "./helpers/token-fixture.js";

const nowEpochSeconds = 1_800_000_000;
type TokenFixture = Awaited<ReturnType<typeof createTokenFixture>>;

async function createExpectedValuesToken(
  compactToken: string,
  fixture: TokenFixture,
): Promise<ExpectedValuesValidatedToken> {
  const parsed = await parseToken(compactToken);
  assert.equal(parsed.ok, true);
  const validated = validateExpectedValues({
    token: parsed.value,
    email: fixture.email,
    nonce: fixture.nonce,
    audience: fixture.audience,
    now: () => nowEpochSeconds * 1_000,
  });
  assert.equal(validated.ok, true);
  return validated.value;
}

function assertPreflightError(
  result: Result<unknown>,
  code: VerificationErrorCode,
): void {
  assert.equal(result.ok, false);
  assert.equal(result.error.stage, "key-binding");
  assert.equal(result.error.code, code);
}
```

Add success cases for direct and selectively disclosed emails:

```ts
void describe("preflightKeyBinding", () => {
  for (const discloseEmail of [false, true]) {
    void it(`preflights a ${discloseEmail ? "selectively disclosed" : "direct"} email token`, async () => {
      const fixture = await createTokenFixture({ discloseEmail });
      const expected = await createExpectedValuesToken(fixture.token, fixture);
      const result = await preflightKeyBinding({ token: expected });
      assert.equal(result.ok, true);
      assert.deepEqual(result.value, {
        token: expected,
        issuer: "accounts.example.com",
      });
    });
  }
});
```

Port the cases from `test/verify-key-binding.test.ts` that cover malformed
public input, inconsistent exact presentations, private holder JWKs, malformed
cryptographic key material, incompatible key types, unsupported algorithms,
unrelated holder signatures, invalid signatures, and mismatched `sd_hash`.
Keep their exact current expected codes. Add issuer cases for malformed `iss`
and `localhost`, both expecting `key-binding` `INVALID_INPUT`.

- [ ] **Step 2: Add failing public-surface assertions**

Update `test/public-types.test.ts` to import and exercise:

```ts
KeyBindingPreflightTokenSchema,
preflightKeyBinding,
type KeyBindingPreflightToken,
```

Add the schema and function to `publicSchemas` and `publicFunctions`, add the
type to `PublicTypes`, and leave the old key-binding exports in those lists
until Task 2 removes them.

- [ ] **Step 3: Run test compilation and verify RED**

Run:

```bash
npm run test:compile
```

Expected: compilation fails because the preflight module, schema, and type do
not exist.

- [ ] **Step 4: Add the additive preflight schema**

In `src/schemas.ts`, add this after
`ExpectedValuesValidatedTokenSchema` without changing the active DNS or final
key-binding schemas yet:

```ts
export const KeyBindingPreflightTokenSchema = z.object({
  token: ExpectedValuesValidatedTokenSchema,
  issuer: nonempty,
});

export type KeyBindingPreflightToken = z.infer<
  typeof KeyBindingPreflightTokenSchema
>;
```

- [ ] **Step 5: Implement `preflightKeyBinding()`**

Create `src/preflight-key-binding.ts`. Copy the cryptographic helper functions
`verifyHolderSignature`, `verifyPresentationHash`, `isHolderKeyAllowed`,
`isAlgorithmCompatibleJwk`, `toJoseJwk`, and `keyBindingError` from
`src/verify-key-binding.ts` without changing their behavior. Use these imports
and top-level implementation:

```ts
import { timingSafeEqual } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { base64UrlToUint8Array, uint8ArrayToBase64Url } from "@sd-jwt/core";
import { compactVerify, importJWK, type JWK } from "jose";
import * as z from "zod";
import { hashFunction } from "./hash.js";
import { isSafeNetworkHostname } from "./network-safety.js";
import { parseToken } from "./parse-token.js";
import { err, errorCause, ok, type Result } from "./result.js";
import {
  ExpectedValuesValidatedTokenSchema,
  KeyBindingPreflightTokenSchema,
  VerifiedEmailSchema,
  type ExpectedValuesValidatedToken,
  type KeyBindingPreflightToken,
  type ParsedToken,
  type PublicJwk,
} from "./schemas.js";
import { validateExpectedValues } from "./validate-expected-values.js";
import { canonicalIssuer } from "./verify-dns-delegation.js";

const PreflightKeyBindingInputSchema = z.object({
  token: ExpectedValuesValidatedTokenSchema,
});

export async function preflightKeyBinding(
  input: unknown,
): Promise<Result<KeyBindingPreflightToken>> {
  const inputResult = parseInput(input);
  if (!inputResult.ok) return inputResult;

  const reconstructed = await reconstructExpectedValues(inputResult.value.token);
  if (!reconstructed.ok) return reconstructed;
  const token = reconstructed.value;

  const issuerResult = canonicalIssuer(token.token.evt.claims.iss);
  if (!issuerResult.ok || !isSafeNetworkHostname(issuerResult.value)) {
    return keyBindingError(
      "INVALID_INPUT",
      "The claimed EVT issuer is not permitted for verification.",
    );
  }

  const signatureResult = await verifyHolderSignature(token.token);
  if (!signatureResult.ok) return signatureResult;
  const hashResult = await verifyPresentationHash(token.token);
  if (!hashResult.ok) return hashResult;

  const prospectiveResult = VerifiedEmailSchema.safeParse({
    email: token.token.evt.claims.email,
    issuer: issuerResult.value,
    audience: token.audience,
    issuedAt: {
      evt: token.token.evt.claims.iat,
      keyBinding: token.token.kb.claims.iat,
    },
    claims: token.token.evt.claims,
  });
  if (!prospectiveResult.success) {
    return keyBindingError(
      "INVALID_INPUT",
      "The prospective verified email could not be represented safely.",
    );
  }

  const result = KeyBindingPreflightTokenSchema.safeParse({
    token,
    issuer: issuerResult.value,
  });
  if (!result.success) {
    return keyBindingError(
      "INVALID_INPUT",
      "The key-binding preflight token could not be represented safely.",
    );
  }
  return ok(result.data);
}
```

Implement the input parser and exact predecessor reconstruction as:

```ts
function parseInput(
  input: unknown,
): Result<z.infer<typeof PreflightKeyBindingInputSchema>> {
  try {
    const result = PreflightKeyBindingInputSchema.safeParse(input);
    return result.success
      ? ok(result.data)
      : keyBindingError(
          "INVALID_INPUT",
          "Key-binding preflight requires an expected-values-validated token.",
          result.error,
        );
  } catch (cause) {
    return keyBindingError(
      "INVALID_INPUT",
      "Key-binding preflight input could not be read safely.",
      cause,
    );
  }
}

async function reconstructExpectedValues(
  supplied: ExpectedValuesValidatedToken,
): Promise<Result<ExpectedValuesValidatedToken>> {
  const parsedResult = await parseToken(supplied.token.token);
  if (!parsedResult.ok) {
    return keyBindingError(
      "INVALID_INPUT",
      "The exact token presentation could not be parsed safely.",
    );
  }
  const reconstructed = validateExpectedValues({
    token: parsedResult.value,
    email: supplied.email,
    nonce: parsedResult.value.kb.claims.nonce,
    audience: supplied.audience,
    maxTokenAgeSeconds: supplied.maxTokenAgeSeconds,
    clockToleranceSeconds: supplied.clockToleranceSeconds,
    now: () => supplied.nowEpochSeconds * 1_000,
  });
  if (!reconstructed.ok) {
    return keyBindingError(
      "INVALID_INPUT",
      "The exact token does not preserve expected-value validation.",
    );
  }
  try {
    return isDeepStrictEqual(reconstructed.value, supplied)
      ? ok(reconstructed.value)
      : keyBindingError(
          "INVALID_INPUT",
          "The expected-values token does not match its exact presentation.",
        );
  } catch (cause) {
    return keyBindingError(
      "INVALID_INPUT",
      "The expected-values token could not be compared safely.",
      cause,
    );
  }
}
```

- [ ] **Step 6: Export the additive preflight API**

In `src/index.ts`, add:

```ts
export { KeyBindingPreflightTokenSchema } from "./schemas.js";
export type { KeyBindingPreflightToken } from "./schemas.js";
export { preflightKeyBinding } from "./preflight-key-binding.js";
```

- [ ] **Step 7: Run focused tests and verify GREEN**

Run:

```bash
npm run test:compile
node --test .test-dist/test/preflight-key-binding.test.js .test-dist/test/public-types.test.js
```

Expected: compilation succeeds and both test files pass with zero failures.

- [ ] **Step 8: Commit the additive primitive**

```bash
git add src/preflight-key-binding.ts src/schemas.ts src/index.ts test/preflight-key-binding.test.ts test/public-types.test.ts
git commit -m "feat: add key binding preflight"
```

### Task 2: Atomically switch the typed pipeline and main orchestrator

**Files:**
- Create: `src/verified-email.ts`
- Remove: `src/verify-key-binding.ts`
- Modify: `src/schemas.ts:205-275`
- Modify: `src/verify-dns-delegation.ts:17-221`
- Modify: `src/verify-issuer-signature.ts:1-640`
- Modify: `src/verify-token.ts:1-160`
- Modify: `src/index.ts:15-67`
- Remove: `test/verify-key-binding.test.ts`
- Modify: `test/verify-dns-delegation.test.ts:1-580`
- Modify: `test/verify-issuer-signature.test.ts:1-1830`
- Modify: `test/verify-token.test.ts:1-810`
- Modify: `test/public-types.test.ts:1-220`

**Interfaces:**
- Consumes: `preflightKeyBinding(input): Promise<Result<KeyBindingPreflightToken>>` from Task 1.
- Produces: `DnsVerifiedToken = { token: KeyBindingPreflightToken; issuer: string }`.
- Produces: `IssuerVerifiedToken = { token: DnsVerifiedToken; metadata: IssuerMetadata }`.
- Produces internally: `verifiedEmailFromIssuerToken(token: IssuerVerifiedToken): VerifiedEmail`.
- Preserves: the complete `verifyEmailToken()` public signature and result shape.
- Removes: `verifyKeyBinding`, `KeyBindingVerifiedTokenSchema`, and `KeyBindingVerifiedToken`.

- [ ] **Step 1: Write failing high-level failure-order tests**

Extend `validInput()` in `test/verify-token.test.ts` to track all network
boundaries:

```ts
const hostCalls: string[] = [];
const resolveHost = (hostname: string) => {
  hostCalls.push(hostname);
  return publicResolveHost();
};
return {
  input: {
    token: fixture.token,
    nonce: fixture.nonce,
    email: fixture.email,
    audience: fixture.audience,
    now: () => nowEpochSeconds * 1_000,
    resolveTxt: (hostname: string) => {
      dnsCalls.push(hostname);
      return Promise.resolve([["iss=accounts.example.com"]]);
    },
    resolveHost,
    fetch: network.fetch,
    ...overrides,
  },
  dnsCalls,
  hostCalls,
  fetchCalls: network.calls,
};
```

Replace the existing post-network key-binding test with:

```ts
void it("rejects every key-binding failure before network access", async () => {
  const fixture = await createTokenFixture();
  const unrelatedHolder = await generateKeyPair("Ed25519");
  const badSignature = await fixture.rebuildToken({
    kbSigningKey: unrelatedHolder.privateKey,
  });
  const badHash = await fixture.rebuildToken({
    sdHashPresentation: "different-presentation~",
  });

  for (const [token, code] of [
    [badSignature.token, "KB_SIGNATURE_INVALID"],
    [badHash.token, "SD_HASH_MISMATCH"],
  ] as const) {
    const { input, dnsCalls, hostCalls, fetchCalls } = validInput(fixture, {
      token,
    });
    const result = await verifyEmailToken(input);
    assertFailure(result, "key-binding", code);
    assert.deepEqual(dnsCalls, []);
    assert.deepEqual(hostCalls, []);
    assert.deepEqual(fetchCalls, []);
  }
});
```

Add a case combining an invalid KB signature with throwing DNS, hostname, and
Fetch dependencies. Assert `KB_SIGNATURE_INVALID` and zero dependency calls.
Add malformed and `localhost` issuer cases and assert `key-binding`
`INVALID_INPUT` with zero dependency calls. Keep the valid external event order:

```ts
[
  "_email-verification.example.com",
  "resolve:accounts.example.com",
  metadataUrl,
  "resolve:keys.accounts.example.com",
  jwksUrl,
]
```

- [ ] **Step 2: Write failing typed-chain tests**

In `test/verify-dns-delegation.test.ts`, replace `createValidatedToken()` with
a helper that calls `preflightKeyBinding()` and pass its result to every DNS
case. Assert successful DNS output is:

```ts
{
  token: preflight,
  issuer: preflight.issuer,
}
```

Add an inconsistent-issuer case that mutates
`preflight.token.token.evt.claims.iss`, leaves `preflight.issuer` unchanged,
and expects DNS `INVALID_INPUT` with zero resolver calls.

In `test/verify-issuer-signature.test.ts`, insert preflight into
`createDnsVerifiedToken()`. Add mutations for the inner preflight issuer,
expected audience, and exact token `sd_hash`. Each must return issuer
`INVALID_INPUT` before hostname resolution or Fetch.

In `test/public-types.test.ts`, remove `verifyKeyBinding`,
`KeyBindingVerifiedTokenSchema`, and `KeyBindingVerifiedToken` from the public
lists. Add:

```ts
// @ts-expect-error The pre-v1 final key-binding stage was replaced by preflight.
assert.equal(publicApi.verifyKeyBinding, undefined);
// @ts-expect-error The pre-v1 final key-binding schema was replaced by preflight.
assert.equal(publicApi.KeyBindingVerifiedTokenSchema, undefined);
```

- [ ] **Step 3: Run test compilation and verify RED**

Run:

```bash
npm run test:compile
```

Expected: compilation fails because DNS still consumes the old predecessor,
the main function still performs final key binding, and the old exports remain.

- [ ] **Step 4: Change the staged schemas together**

In `src/schemas.ts`, retain `KeyBindingPreflightTokenSchema`, replace the DNS
shape, and make the final schema independent:

```ts
export const DnsVerifiedTokenSchema = z.object({
  token: KeyBindingPreflightTokenSchema,
  issuer: nonempty,
});

export const IssuerVerifiedTokenSchema = z.object({
  token: DnsVerifiedTokenSchema,
  metadata: IssuerMetadataSchema,
});

export const VerifiedEmailSchema = z.object({
  email: z.email(),
  issuer: nonempty,
  audience: z.url(),
  issuedAt: z.object({
    evt: epochSeconds,
    keyBinding: epochSeconds,
  }),
  claims: EvtClaimsSchema,
});
```

Remove `KeyBindingVerifiedTokenSchema` and its inferred type. Keep
`VerifiedEmail = z.infer<typeof VerifiedEmailSchema>`.

- [ ] **Step 5: Make DNS consume preflight**

Change `VerifyDnsDelegationInputSchema.token` to
`KeyBindingPreflightTokenSchema`. Before `resolveRecords()`, check the locally
claimed issuer without doing cryptographic work again:

```ts
const claimedIssuerResult = canonicalIssuer(token.token.token.evt.claims.iss);
if (
  !claimedIssuerResult.ok ||
  claimedIssuerResult.value !== token.issuer
) {
  return invalidInput(
    "DNS verification requires a preflight token with a consistent canonical issuer.",
  );
}
const emailDomain = token.token.email.slice(
  token.token.email.lastIndexOf("@") + 1,
);
```

Keep TXT parsing unchanged and build `DnsVerifiedTokenSchema` from `{ token,
issuer: claimedIssuerResult.value }`. Update the public input error message to
name a key-binding-preflight token.

- [ ] **Step 6: Split issuer public revalidation from the network core**

Change `verifyIssuerSignature()` to revalidate direct public staged input
before calling the internal controlled function:

```ts
export async function verifyIssuerSignature(
  input: unknown,
): Promise<Result<IssuerVerifiedToken>> {
  const inputResult = parseInput(input);
  if (!inputResult.ok) return inputResult;
  const reconstructed = await revalidateDnsVerifiedToken(inputResult.value.token);
  if (!reconstructed.ok) return reconstructed;
  const { signal } = inputResult.value;
  return verifyIssuerSignatureWithControl(
    { ...inputResult.value, token: reconstructed.value },
    createRequestControl({
      ...(signal === undefined ? {} : { signal }),
      timeoutMs: null,
    }),
  );
}
```

Replace the old issuer reconstruction helper with:

```ts
async function revalidateDnsVerifiedToken(
  supplied: DnsVerifiedToken,
): Promise<Result<DnsVerifiedToken>> {
  const preflightResult = await preflightKeyBinding({
    token: supplied.token.token,
  });
  if (!preflightResult.ok) {
    return issuerError(
      "INVALID_INPUT",
      "The DNS-verified token does not preserve key-binding preflight.",
    );
  }
  const matches = safeDeepStrictEqual(
    preflightResult.value,
    supplied.token,
    "Key-binding preflight invariants could not be compared safely.",
  );
  if (!matches.ok) return matches;
  if (!matches.value || supplied.issuer !== preflightResult.value.issuer) {
    return issuerError(
      "INVALID_INPUT",
      "The DNS-verified token is inconsistent with key-binding preflight.",
    );
  }
  const result = DnsVerifiedTokenSchema.safeParse({
    token: preflightResult.value,
    issuer: supplied.issuer,
  });
  return result.success
    ? ok(result.data)
    : issuerError(
        "INVALID_INPUT",
        "The DNS-verified token could not be represented safely.",
      );
}
```

Make `verifyIssuerSignatureWithControl()` the network core used by
`verifyEmailToken()`. Remove its old reconstruction call. Derive its values as:

```ts
const preflight = inputToken.token;
const parsedToken = preflight.token.token;
const metadataUrl =
  `https://${inputToken.issuer}/.well-known/email-verification`;
const algorithm = parsedToken.evt.header.alg;
```

Keep all existing network-safety and request-control work in its current order.
Pass `parsedToken.evt.compact` to `verifyEvtSignature()`. The public wrapper
reruns preflight because staged values are structurally forgeable; the main
function calls the controlled network core with its in-process DNS result and
does not repeat local cryptography.

- [ ] **Step 7: Add pure authenticated-result projection**

Create `src/verified-email.ts`:

```ts
import type { IssuerVerifiedToken, VerifiedEmail } from "./schemas.js";

export function verifiedEmailFromIssuerToken(
  token: IssuerVerifiedToken,
): VerifiedEmail {
  const preflight = token.token.token;
  const parsed = preflight.token.token;
  return {
    email: parsed.evt.claims.email,
    issuer: token.token.issuer,
    audience: preflight.token.audience,
    issuedAt: {
      evt: parsed.evt.claims.iat,
      keyBinding: parsed.kb.claims.iat,
    },
    claims: parsed.evt.claims,
  };
}
```

Keep this function internal. Its output shape was already validated during
preflight, so it returns `VerifiedEmail` rather than another fallible `Result`.

- [ ] **Step 8: Reorder the main function**

In `src/verify-token.ts`, insert this block between expected-value validation
and DNS:

```ts
const controlledPreflight = await runControlledOperation(control, null, () =>
  preflightKeyBinding({ token: expected.value }),
);
if (!controlledPreflight.ok) {
  if ("interruption" in controlledPreflight) {
    return interruptionResult(
      "key-binding",
      "Key-binding preflight",
      controlledPreflight.interruption,
    );
  }
  return invalidInput(
    "Key binding could not be preflighted safely.",
    controlledPreflight.cause,
  );
}
const preflight = controlledPreflight.value;
if (!preflight.ok) return preflight;
```

Pass `preflight.value` to `verifyDnsDelegationWithControl()`. Remove the entire
post-issuer `verifyKeyBinding()` block and finalize with:

```ts
const verifiedEmail = verifiedEmailFromIssuerToken(issuerVerified.value);
const finalInterruption = checkInterruption(control);
if (finalInterruption !== undefined) {
  return interruptionResult(
    "issuer",
    "Verified result finalization",
    finalInterruption,
  );
}
return ok(verifiedEmail);
```

Import `preflightKeyBinding` and `verifiedEmailFromIssuerToken`. Remove imports
of `verifyKeyBinding` and `VerifiedEmailSchema`. Keep the outer catch and every
request-control checkpoint.

- [ ] **Step 9: Remove the obsolete stage and exports**

Delete `src/verify-key-binding.ts` and `test/verify-key-binding.test.ts` after
confirming every cryptographic failure case exists in
`test/preflight-key-binding.test.ts`. Remove the old schema, type, and function
exports from `src/index.ts`; keep the Task 1 preflight exports.

- [ ] **Step 10: Update cancellation tests for the new order**

In `test/verify-token.test.ts`, replace post-issuer key-binding cancellation
cases with:

- cancellation observed during asynchronous preflight returns
  `key-binding` `REQUEST_ABORTED` and starts no network work;
- an overall timeout observed during preflight returns `key-binding`
  `REQUEST_TIMEOUT` and starts no network work; and
- cancellation queued after issuer authentication is caught by the final
  issuer checkpoint and does not return success.

Keep the existing assertions that arbitrary abort reasons are not exposed.

- [ ] **Step 11: Run focused tests and verify GREEN**

Run:

```bash
npm run test:compile
node --test .test-dist/test/preflight-key-binding.test.js .test-dist/test/verify-dns-delegation.test.js .test-dist/test/verify-issuer-signature.test.js .test-dist/test/verify-token.test.js .test-dist/test/public-types.test.js
```

Expected: all five test files pass with zero failures. Invalid local tokens
must show zero DNS, hostname-resolution, and Fetch calls. Valid tokens must
retain the existing external-operation order.

- [ ] **Step 12: Run the complete unit suite**

Run:

```bash
npm test
```

Expected: all unit tests pass with zero failures.

- [ ] **Step 13: Commit the atomic pipeline switch**

```bash
git add src/preflight-key-binding.ts src/verified-email.ts src/verify-key-binding.ts src/schemas.ts src/verify-dns-delegation.ts src/verify-issuer-signature.ts src/verify-token.ts src/index.ts test/preflight-key-binding.test.ts test/verify-key-binding.test.ts test/verify-dns-delegation.test.ts test/verify-issuer-signature.test.ts test/verify-token.test.ts test/public-types.test.ts
git commit -m "feat: reject local failures before network access"
```

### Task 3: Document the pre-v1 migration and verify the package

**Files:**
- Modify: `README.md:257-285`
- Modify: `CHANGELOG.md:7-9`

**Interfaces:**
- Documents: stable `verifyEmailToken()` entry point.
- Documents: replacement of the advanced staged key-binding API.
- Documents: conditional, unauthenticated meaning of preflight success.

- [ ] **Step 1: Update the README verification order**

Replace the current list with:

```md
1. `parseToken()` validates the SD-JWT token and resolves disclosures.
2. `validateExpectedValues()` rejects unexpected claims and stale tokens.
3. `preflightKeyBinding()` verifies the KB-JWT signature and `sd_hash` against
   the holder key claimed by the EVT. The claimed key is not trusted yet.
4. `verifyDnsDelegation()` confirms that the email domain delegates to the
   claimed issuer.
5. `verifyIssuerSignature()` retrieves issuer metadata and JWKS, then
   authenticates the exact EVT and the `cnf.jwk` used during preflight.
6. `verifyEmailToken()` returns the preflighted values only after every stage
   succeeds.
```

Follow it with:

```md
Use `verifyEmailToken()` as the application entry point. The exported stages
are advanced building blocks. A successful key-binding preflight is only a
conditional proof against the key claimed by an unauthenticated EVT; it is not
a verified email identity until issuer verification succeeds.
```

- [ ] **Step 2: Add the changelog migration note**

Under `## [Unreleased]`, add:

```md
### Changed

- Reordered `verifyEmailToken()` so all locally detectable token and
  key-binding failures occur before DNS or HTTP requests.
- Replaced the pre-v1 `verifyKeyBinding`, `KeyBindingVerifiedTokenSchema`, and
  `KeyBindingVerifiedToken` staged exports with `preflightKeyBinding`,
  `KeyBindingPreflightTokenSchema`, and `KeyBindingPreflightToken`.
  `verifyEmailToken()` keeps the same input and output API.
```

- [ ] **Step 3: Run documentation and source hygiene checks**

Run:

```bash
rg -n "verifyKeyBinding|KeyBindingVerifiedToken" README.md CHANGELOG.md src test
npm run format:check
git diff --check
```

Expected: the search reports only the intentional changelog migration note and
the public-surface tests that assert the old names are absent; Prettier reports
all files matched; `git diff --check` exits without output.

- [ ] **Step 4: Run full verification**

Run:

```bash
npm run clean:test && npm run check
```

Expected: formatting, typecheck, lint, build, test compilation, and every unit
test pass with zero failures.

- [ ] **Step 5: Inspect the generated declarations**

Run:

```bash
rg -n "verifyEmailToken|preflightKeyBinding|KeyBindingPreflightToken|verifyKeyBinding|KeyBindingVerifiedToken" dist/index.d.ts dist/schemas.d.ts dist/preflight-key-binding.d.ts
```

Expected: `verifyEmailToken`, `preflightKeyBinding`, and the preflight schema
and type are present; removed key-binding names are absent.

- [ ] **Step 6: Commit documentation**

```bash
git add README.md CHANGELOG.md
git commit -m "docs: explain preflight verification order"
```

- [ ] **Step 7: Review the complete branch**

Run:

```bash
git status --short --branch
git diff --stat main...HEAD
git log --oneline --decorate main..HEAD
```

Expected: the worktree is clean; the branch contains the design and plan
commits plus three implementation/documentation commits; the diff is limited
to the specified source, tests, README, changelog, design, and plan files.

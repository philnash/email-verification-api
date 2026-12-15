import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DisclosureTupleSchema,
  DnsVerifiedTokenSchema,
  EvtClaimsSchema,
  EvtHeaderSchema,
  EvtRawClaimsSchema,
  ExternalRequestTimeoutsSchema,
  ExpectedValuesInputSchema,
  ExpectedValuesValidatedTokenSchema,
  IssuerMetadataSchema,
  IssuerVerifiedTokenSchema,
  JsonWebKeySetSchema,
  KbClaimsSchema,
  KbHeaderSchema,
  KeyBindingPreflightTokenSchema,
  ParsedTokenSchema,
  PublicJwkSchema,
  ResolvedAddressSchema,
  ResolvedAddressesSchema,
  ResolveHostSchema,
  VerificationErrorCodeSchema,
  VerificationErrorSchema,
  VerificationStageSchema,
  VerifiedEmailSchema,
  VerifyEmailTokenInputSchema,
  err,
  isErr,
  isOk,
  ok,
  parseToken,
  preflightKeyBinding,
  validateExpectedValues,
  verifyDnsDelegation,
  verifyEmailToken,
  verifyIssuerSignature,
} from "../src/index.js";
import type {
  DnsVerifiedToken,
  EvtClaims,
  EvtHeader,
  EvtRawClaims,
  ExternalRequestTimeouts,
  ExpectedValuesValidatedToken,
  IssuerMetadata,
  IssuerVerifiedToken,
  JsonWebKeySet,
  KbClaims,
  KbHeader,
  KeyBindingPreflightToken,
  ParsedToken,
  PublicJwk,
  ResolvedAddress,
  ResolveHost,
  Result,
  VerificationError,
  VerificationErrorCode,
  VerificationStage,
  VerifiedEmail,
  VerifyEmailTokenInput,
} from "../src/index.js";
import * as publicApi from "../src/index.js";

const publicSchemas = [
  DisclosureTupleSchema,
  DnsVerifiedTokenSchema,
  EvtClaimsSchema,
  EvtHeaderSchema,
  EvtRawClaimsSchema,
  ExternalRequestTimeoutsSchema,
  ExpectedValuesInputSchema,
  ExpectedValuesValidatedTokenSchema,
  IssuerMetadataSchema,
  IssuerVerifiedTokenSchema,
  JsonWebKeySetSchema,
  KbClaimsSchema,
  KbHeaderSchema,
  KeyBindingPreflightTokenSchema,
  ParsedTokenSchema,
  PublicJwkSchema,
  ResolvedAddressSchema,
  ResolvedAddressesSchema,
  ResolveHostSchema,
  VerificationErrorCodeSchema,
  VerificationErrorSchema,
  VerificationStageSchema,
  VerifiedEmailSchema,
  VerifyEmailTokenInputSchema,
];

const publicFunctions = [
  err,
  isErr,
  isOk,
  ok,
  parseToken,
  preflightKeyBinding,
  validateExpectedValues,
  verifyDnsDelegation,
  verifyEmailToken,
  verifyIssuerSignature,
];

// Marks values that exist only to be type-checked as used.
function compileOnly(...values: unknown[]): void {
  assert.ok(values.length > 0);
}

async function compilePublicApi(input: VerifyEmailTokenInput): Promise<void> {
  const controller = new AbortController();
  const externalRequestTimeouts: ExternalRequestTimeouts = {
    resolveTxtMs: 2_000,
    resolveHostMs: null,
    metadataFetchMs: 4_000,
    jwksFetchMs: 4_000,
  };
  ExternalRequestTimeoutsSchema.parse(externalRequestTimeouts);
  const controlledInput: VerifyEmailTokenInput = {
    ...input,
    signal: controller.signal,
    timeoutMs: 10_000,
    timeouts: externalRequestTimeouts,
  };
  const abortedCode: VerificationErrorCode = "REQUEST_ABORTED";
  const timeoutCode: VerificationErrorCode = "REQUEST_TIMEOUT";
  const resolveHost: ResolveHost = () =>
    Promise.resolve([{ address: "8.8.8.8", family: 4 }]);
  const inputWithResolver: VerifyEmailTokenInput = { ...input, resolveHost };
  const resolvedAddress: ResolvedAddress = {
    address: "8.8.8.8",
    family: 4,
  };
  compileOnly(inputWithResolver, resolvedAddress, abortedCode, timeoutCode);
  const result = await verifyEmailToken(controlledInput);
  if (result.ok) {
    const email: string = result.value.email;
    const issuer: string = result.value.issuer;
    // @ts-expect-error A successful Result has no error branch.
    compileOnly(result.error);
    compileOnly(email, issuer);
  } else {
    const code: VerificationErrorCode = result.error.code;
    // @ts-expect-error A failed Result has no value branch.
    compileOnly(result.value);
    compileOnly(code);
  }
}

function rejectIncompleteInputAtCompileTime(): void {
  // @ts-expect-error The public input requires an audience.
  void verifyEmailToken({
    token: "token",
    nonce: "nonce",
    email: "user@example.com",
  });
}

type PublicTypes = readonly [
  DnsVerifiedToken,
  EvtClaims,
  EvtHeader,
  EvtRawClaims,
  ExternalRequestTimeouts,
  ExpectedValuesValidatedToken,
  IssuerMetadata,
  IssuerVerifiedToken,
  JsonWebKeySet,
  KbClaims,
  KbHeader,
  KeyBindingPreflightToken,
  ParsedToken,
  PublicJwk,
  ResolvedAddress,
  ResolveHost,
  Result<VerifiedEmail>,
  VerificationError,
  VerificationErrorCode,
  VerificationStage,
  VerifiedEmail,
  VerifyEmailTokenInput,
];

function acceptPublicTypes(value: PublicTypes): PublicTypes {
  return value;
}

void describe("public API", () => {
  void it("exports the documented runtime surface", () => {
    assert.equal(
      publicSchemas.every((schema) => typeof schema.parse === "function"),
      true,
    );
    assert.equal(
      publicFunctions.every((operation) => typeof operation === "function"),
      true,
    );
    // @ts-expect-error canonicalIssuer is an internal normalization helper.
    assert.equal(publicApi.canonicalIssuer, undefined);
    // @ts-expect-error errorCause is an internal error-construction helper.
    assert.equal(publicApi.errorCause, undefined);
    // @ts-expect-error ASCII inspection is an internal security helper.
    assert.equal(publicApi.containsAsciiWhitespaceOrControl, undefined);
    // @ts-expect-error Default DNS wrappers are internal implementation details.
    assert.equal(publicApi.defaultResolveHost, undefined);
    // @ts-expect-error createRequestControl is an internal primitive.
    assert.equal(publicApi.createRequestControl, undefined);
    // @ts-expect-error runControlledOperation is an internal primitive.
    assert.equal(publicApi.runControlledOperation, undefined);
    // @ts-expect-error The pre-v1 final key-binding stage was replaced by preflight.
    assert.equal(publicApi.verifyKeyBinding, undefined);
    // @ts-expect-error The pre-v1 final key-binding schema was replaced by preflight.
    assert.equal(publicApi.KeyBindingVerifiedTokenSchema, undefined);
    assert.equal(typeof compilePublicApi, "function");
    assert.equal(typeof rejectIncompleteInputAtCompileTime, "function");
    assert.equal(typeof acceptPublicTypes, "function");
  });
});

export {
  err,
  isErr,
  isOk,
  ok,
  VerificationErrorCodeSchema,
  VerificationErrorSchema,
  VerificationStageSchema,
} from "./result.js";
export type {
  Result,
  VerificationError,
  VerificationErrorCode,
  VerificationStage,
} from "./result.js";

export {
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
  KeyBindingVerifiedTokenSchema,
  ParsedTokenSchema,
  PublicJwkSchema,
  ResolvedAddressSchema,
  ResolvedAddressesSchema,
  ResolveHostSchema,
  VerifiedEmailSchema,
  VerifyEmailTokenInputSchema,
} from "./schemas.js";
export type {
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
  KeyBindingVerifiedToken,
  ParsedToken,
  PublicJwk,
  ResolvedAddress,
  ResolveHost,
  VerifiedEmail,
  VerifyEmailTokenInput,
} from "./schemas.js";

export { parseToken } from "./parse-token.js";
export { preflightKeyBinding } from "./preflight-key-binding.js";
export { validateExpectedValues } from "./validate-expected-values.js";
export { verifyDnsDelegation } from "./verify-dns-delegation.js";
export { verifyEmailToken } from "./verify-token.js";
export { verifyIssuerSignature } from "./verify-issuer-signature.js";
export { verifyKeyBinding } from "./verify-key-binding.js";

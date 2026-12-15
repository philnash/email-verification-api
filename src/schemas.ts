import {
  lookup as nodeLookup,
  resolveTxt as defaultResolveTxt,
} from "node:dns/promises";
import * as z from "zod";

const base64url = z.base64url().min(1);
const nonempty = z.string().min(1);
const epochSeconds = z.number().int().nonnegative();
// Validate URLs without rewriting them. url trims its output and, from zod
// 4.6, also deletes ASCII tabs and newlines, which would hide raw characters
// from the whitespace and control checks in later verification stages.
const url = z.string().refine((value) => URL.canParse(value), {
  error: "Invalid URL",
});

export const DisclosureTupleSchema = z.union([
  z.tuple([z.string(), z.unknown()]),
  z.tuple([z.string(), z.string(), z.unknown()]),
]);

const CommonPublicJwkProperties = {
  alg: nonempty.optional(),
  kid: nonempty.optional(),
  use: nonempty.optional(),
  key_ops: z.array(nonempty).optional(),
  ext: z.boolean().optional(),
  x5c: z.array(nonempty).optional(),
  x5t: base64url.optional(),
  "x5t#S256": base64url.optional(),
  x5u: url.optional(),
};

const privateJwkParameters = [
  "d",
  "dp",
  "dq",
  "k",
  "oth",
  "p",
  "priv",
  "q",
  "qi",
];

export const PublicJwkSchema = z
  .discriminatedUnion("kty", [
    z.looseObject({
      ...CommonPublicJwkProperties,
      kty: z.literal("RSA"),
      e: base64url,
      n: base64url,
    }),
    z.looseObject({
      ...CommonPublicJwkProperties,
      kty: z.literal("EC"),
      crv: nonempty,
      x: base64url,
      y: base64url,
    }),
    z.looseObject({
      ...CommonPublicJwkProperties,
      kty: z.literal("OKP"),
      crv: nonempty,
      x: base64url,
    }),
  ])
  .superRefine((jwk, context) => {
    for (const parameter of privateJwkParameters) {
      if (parameter in jwk) {
        context.addIssue({
          code: "custom",
          message: `A public JWK must not contain the private parameter ${parameter}.`,
          path: [parameter],
        });
      }
    }
  });

export const EvtHeaderSchema = z.looseObject({
  alg: nonempty.refine((value) => value !== "none"),
  kid: nonempty.optional(),
  typ: z.literal("evt+jwt"),
});

const ConfirmationSchema = z.object({ jwk: PublicJwkSchema });

export const EvtRawClaimsSchema = z.looseObject({
  iss: nonempty,
  iat: epochSeconds,
  cnf: ConfirmationSchema,
  email: z.email().optional(),
  email_verified: z.boolean(),
  _sd: z.array(base64url).optional(),
  _sd_alg: nonempty.optional(),
});

export const EvtClaimsSchema = z.looseObject({
  iss: nonempty,
  iat: epochSeconds,
  cnf: ConfirmationSchema,
  email: z.email(),
  email_verified: z.boolean(),
});

export const KbHeaderSchema = z.looseObject({
  alg: nonempty.refine((value) => value !== "none"),
  typ: z.literal("kb+jwt"),
});

export const KbClaimsSchema = z.looseObject({
  aud: url,
  nonce: nonempty,
  iat: epochSeconds,
  sd_hash: base64url,
});

const EvtTokenSchema = z.object({
  compact: nonempty,
  header: EvtHeaderSchema,
  rawClaims: EvtRawClaimsSchema,
  claims: EvtClaimsSchema,
  signature: base64url,
});

const KbTokenSchema = z.object({
  compact: nonempty,
  header: KbHeaderSchema,
  claims: KbClaimsSchema,
  signature: base64url,
});

export const ParsedTokenSchema = z.object({
  token: nonempty,
  evt: EvtTokenSchema,
  kb: KbTokenSchema,
  disclosures: z.array(base64url),
  presentation: nonempty,
});

const timingSeconds = z.number().nonnegative();
const ClockSchema = z
  .custom<() => number>((value) => typeof value === "function")
  .optional()
  .transform((value) => value ?? (() => Date.now()));

type FetchFunction = typeof globalThis.fetch;
type ResolveTxtFunction = typeof defaultResolveTxt;

export const ResolvedAddressSchema = z.object({
  address: z.string().min(1),
  family: z.union([z.literal(4), z.literal(6)]),
});

export const ResolvedAddressesSchema = z
  .array(ResolvedAddressSchema)
  .min(1)
  .max(20);
const UnboundedResolvedAddressesSchema = z.array(ResolvedAddressSchema);

export type ResolvedAddress = z.infer<typeof ResolvedAddressSchema>;
export type ResolveHost = (
  hostname: string,
) => Promise<readonly ResolvedAddress[]>;

export function normalizeDefaultLookupAddresses(
  value: unknown,
): readonly ResolvedAddress[] {
  try {
    const result = UnboundedResolvedAddressesSchema.safeParse(value);
    return result.success ? result.data : [];
  } catch {
    return [];
  }
}

export const defaultResolveHost: ResolveHost = async (hostname) => {
  const addresses = await nodeLookup(hostname, {
    all: true,
    order: "verbatim",
  });
  return normalizeDefaultLookupAddresses(addresses);
};

const FetchSchema = z.custom<FetchFunction>(
  (value) => typeof value === "function",
);
const ResolveTxtSchema = z.custom<ResolveTxtFunction>(
  (value) => typeof value === "function",
);
export const ResolveHostSchema = z.custom<ResolveHost>(
  (value) => typeof value === "function",
);

export const TimeoutMillisecondsSchema = z.number().int().positive().nullable();
export const AbortSignalSchema = z.custom<AbortSignal>(
  (value) => value instanceof AbortSignal,
);

export const ExternalRequestTimeoutsSchema = z.object({
  resolveTxtMs: TimeoutMillisecondsSchema.optional(),
  resolveHostMs: TimeoutMillisecondsSchema.optional(),
  metadataFetchMs: TimeoutMillisecondsSchema.optional(),
  jwksFetchMs: TimeoutMillisecondsSchema.optional(),
});

export type ExternalRequestTimeouts = z.input<
  typeof ExternalRequestTimeoutsSchema
>;
export interface NormalizedExternalRequestTimeouts {
  resolveTxtMs: number | null;
  resolveHostMs: number | null;
  metadataFetchMs: number | null;
  jwksFetchMs: number | null;
}

function normalizeExternalRequestTimeouts(
  value: ExternalRequestTimeouts | null | undefined,
): NormalizedExternalRequestTimeouts {
  return {
    resolveTxtMs: value?.resolveTxtMs ?? null,
    resolveHostMs: value?.resolveHostMs ?? null,
    metadataFetchMs: value?.metadataFetchMs ?? null,
    jwksFetchMs: value?.jwksFetchMs ?? null,
  };
}

export const ExpectedValuesInputSchema = z.object({
  token: ParsedTokenSchema,
  email: z.email(),
  nonce: nonempty,
  audience: url,
  maxTokenAgeSeconds: timingSeconds.default(300),
  clockToleranceSeconds: timingSeconds.default(60),
  now: ClockSchema,
});

export const ExpectedValuesValidatedTokenSchema = z.object({
  token: ParsedTokenSchema,
  email: z.email(),
  audience: url,
  maxTokenAgeSeconds: timingSeconds,
  clockToleranceSeconds: timingSeconds,
  nowEpochSeconds: epochSeconds,
});

export const KeyBindingPreflightTokenSchema = z.object({
  token: ExpectedValuesValidatedTokenSchema,
  issuer: nonempty,
});

export const DnsVerifiedTokenSchema = z.object({
  token: KeyBindingPreflightTokenSchema,
  issuer: nonempty,
});

export const IssuerMetadataSchema = z.looseObject({
  // Preserve the exact string for comparison with the discovery origin.
  issuer: nonempty,
  issuance_endpoint: url,
  jwks_uri: url,
  signing_alg_values_supported: z
    .array(nonempty.refine((value) => value !== "none"))
    .min(1)
    .default(["EdDSA"]),
});

export const JsonWebKeySetSchema = z.object({
  keys: z.array(PublicJwkSchema).min(1).max(20),
});

export const IssuerVerifiedTokenSchema = z.object({
  token: DnsVerifiedTokenSchema,
  metadata: IssuerMetadataSchema,
});

export const VerifiedEmailSchema = z.object({
  email: z.email(),
  issuer: nonempty,
  audience: url,
  issuedAt: z.object({
    evt: epochSeconds,
    keyBinding: epochSeconds,
  }),
  claims: EvtClaimsSchema,
});

export const VerifyEmailTokenInputSchema = z.object({
  token: nonempty,
  nonce: nonempty,
  email: z.email(),
  audience: url,
  maxTokenAgeSeconds: timingSeconds.default(300),
  clockToleranceSeconds: timingSeconds.default(60),
  fetch: FetchSchema.optional().transform((value) => value ?? globalThis.fetch),
  resolveTxt: ResolveTxtSchema.optional().transform(
    (value) => value ?? defaultResolveTxt,
  ),
  resolveHost: ResolveHostSchema.optional().transform(
    (value) => value ?? defaultResolveHost,
  ),
  now: ClockSchema,
  signal: AbortSignalSchema.optional(),
  timeoutMs: TimeoutMillisecondsSchema.optional().transform(
    (value) => value ?? null,
  ),
  timeouts: ExternalRequestTimeoutsSchema.nullable()
    .optional()
    .transform(normalizeExternalRequestTimeouts),
});

export type PublicJwk = z.infer<typeof PublicJwkSchema>;
export type EvtHeader = z.infer<typeof EvtHeaderSchema>;
export type EvtRawClaims = z.infer<typeof EvtRawClaimsSchema>;
export type EvtClaims = z.infer<typeof EvtClaimsSchema>;
export type KbHeader = z.infer<typeof KbHeaderSchema>;
export type KbClaims = z.infer<typeof KbClaimsSchema>;
export type ParsedToken = z.infer<typeof ParsedTokenSchema>;
export type ExpectedValuesValidatedToken = z.infer<
  typeof ExpectedValuesValidatedTokenSchema
>;
export type KeyBindingPreflightToken = z.infer<
  typeof KeyBindingPreflightTokenSchema
>;
export type DnsVerifiedToken = z.infer<typeof DnsVerifiedTokenSchema>;
export type IssuerMetadata = z.infer<typeof IssuerMetadataSchema>;
export type JsonWebKeySet = z.infer<typeof JsonWebKeySetSchema>;
export type IssuerVerifiedToken = z.infer<typeof IssuerVerifiedTokenSchema>;
export type VerifyEmailTokenInput = z.input<typeof VerifyEmailTokenInputSchema>;
export type VerifiedEmail = z.infer<typeof VerifiedEmailSchema>;

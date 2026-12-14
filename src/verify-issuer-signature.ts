import { isDeepStrictEqual } from "node:util";
import { compactVerify, errors, importJWK } from "jose";
import * as z from "zod";
import { isAlgorithmCompatibleJwk, toJoseJwk } from "./jwk.js";
import {
  isSafeNetworkHostname,
  validateResolvedAddresses,
} from "./network-safety.js";
import { preflightKeyBinding } from "./preflight-key-binding.js";
import {
  checkInterruption,
  createRequestControl,
  interruptionResult,
  runControlledOperation,
  type RequestControl,
} from "./request-control.js";
import { err, errorCause, ok, type Result } from "./result.js";
import { containsAsciiWhitespaceOrControl } from "./security-text.js";
import {
  AbortSignalSchema,
  DnsVerifiedTokenSchema,
  defaultResolveHost,
  IssuerMetadataSchema,
  IssuerVerifiedTokenSchema,
  JsonWebKeySetSchema,
  ResolveHostSchema,
  TimeoutMillisecondsSchema,
  type DnsVerifiedToken,
  type IssuerMetadata,
  type IssuerVerifiedToken,
  type JsonWebKeySet,
  type PublicJwk,
  type ResolveHost,
} from "./schemas.js";

const MAXIMUM_MATCHING_KEYS = 10;

type FetchFunction = typeof globalThis.fetch;
type JsonReader = () => unknown;
type DocumentKind = "metadata" | "JWKS";

const FetchSchema = z.custom<FetchFunction>(
  (value) => typeof value === "function",
);

const VerifyIssuerSignatureInputSchema = z.object({
  token: DnsVerifiedTokenSchema,
  fetch: FetchSchema.optional().transform((value) => value ?? globalThis.fetch),
  resolveHost: ResolveHostSchema.optional().transform(
    (value) => value ?? defaultResolveHost,
  ),
  signal: AbortSignalSchema.optional(),
  resolveHostTimeoutMs: TimeoutMillisecondsSchema.optional().transform(
    (value) => value ?? null,
  ),
  metadataFetchTimeoutMs: TimeoutMillisecondsSchema.optional().transform(
    (value) => value ?? null,
  ),
  jwksFetchTimeoutMs: TimeoutMillisecondsSchema.optional().transform(
    (value) => value ?? null,
  ),
});

const FetchResponseSchema = z.looseObject({
  ok: z.boolean(),
  status: z.number().int().nonnegative().max(599),
  url: z.string(),
  redirected: z.boolean(),
  json: z.custom<JsonReader>((value) => typeof value === "function"),
});

export async function verifyIssuerSignature(
  input: unknown,
): Promise<Result<IssuerVerifiedToken>> {
  const inputResult = parseInput(input);
  if (!inputResult.ok) return inputResult;

  const { signal } = inputResult.value;
  const control = createRequestControl({
    signal,
    timeoutMs: null,
  });
  const controlledRevalidation = await runControlledOperation(
    control,
    null,
    () => revalidateDnsVerifiedToken(inputResult.value.token),
  );
  if (!controlledRevalidation.ok) {
    if ("interruption" in controlledRevalidation) {
      return interruptionResult(
        "issuer",
        "Issuer token preflight revalidation",
        controlledRevalidation.interruption,
      );
    }
    return issuerError(
      "INVALID_INPUT",
      "The DNS-verified token could not be revalidated safely.",
      controlledRevalidation.cause,
    );
  }
  const reconstructed = controlledRevalidation.value;
  if (!reconstructed.ok) return reconstructed;

  return verifyIssuerSignatureWithControl(
    { ...inputResult.value, token: reconstructed.value },
    control,
  );
}

export async function verifyIssuerSignatureWithControl(
  input: z.infer<typeof VerifyIssuerSignatureInputSchema>,
  control: RequestControl,
): Promise<Result<IssuerVerifiedToken>> {
  const {
    token: inputToken,
    fetch,
    resolveHost,
    resolveHostTimeoutMs,
    metadataFetchTimeoutMs,
    jwksFetchTimeoutMs,
  } = input;
  const initialInterruption = checkInterruption(control);
  if (initialInterruption !== undefined) {
    return interruptionResult(
      "issuer",
      "Issuer verification",
      initialInterruption,
    );
  }
  const preflight = inputToken.token;
  const parsedToken = preflight.token.token;
  const issuerOrigin = `https://${inputToken.issuer}`;
  const metadataUrl = `${issuerOrigin}/.well-known/email-verification`;

  const metadataDocument = await fetchJsonDocument({
    control,
    fetch,
    url: metadataUrl,
    kind: "metadata",
    resolveHost,
    resolveHostTimeoutMs,
    timeoutMs: metadataFetchTimeoutMs,
  });
  if (!metadataDocument.ok) return metadataDocument;

  const metadataResult = parseMetadata(metadataDocument.value, issuerOrigin);
  const metadataInterruption = checkInterruption(control);
  if (metadataInterruption !== undefined) {
    return interruptionResult(
      "issuer",
      "Issuer metadata processing",
      metadataInterruption,
    );
  }
  if (!metadataResult.ok) return metadataResult;
  const metadata = metadataResult.value;

  const algorithm = parsedToken.evt.header.alg;
  if (!metadata.signing_alg_values_supported.includes(algorithm)) {
    return issuerError(
      "ALGORITHM_UNSUPPORTED",
      "The EVT signing algorithm is not advertised by the issuer.",
    );
  }

  const jwksDocument = await fetchJsonDocument({
    control,
    fetch,
    url: metadata.jwks_uri,
    kind: "JWKS",
    resolveHost,
    resolveHostTimeoutMs,
    timeoutMs: jwksFetchTimeoutMs,
  });
  if (!jwksDocument.ok) return jwksDocument;

  const jwksResult = parseJwks(jwksDocument.value);
  const jwksInterruption = checkInterruption(control);
  if (jwksInterruption !== undefined) {
    return interruptionResult(
      "issuer",
      "Issuer JWKS processing",
      jwksInterruption,
    );
  }
  if (!jwksResult.ok) return jwksResult;

  const controlledSignature = await runControlledOperation(control, null, () =>
    verifyEvtSignature(
      parsedToken.evt.compact,
      algorithm,
      parsedToken.evt.header.kid,
      jwksResult.value,
    ),
  );
  if (!controlledSignature.ok) {
    if ("interruption" in controlledSignature) {
      return interruptionResult(
        "issuer",
        "EVT signature verification",
        controlledSignature.interruption,
      );
    }
    return issuerError(
      "EVT_SIGNATURE_INVALID",
      "The EVT signature could not be verified safely.",
      controlledSignature.cause,
    );
  }
  const signatureResult = controlledSignature.value;
  if (!signatureResult.ok) return signatureResult;

  const verifiedResult = IssuerVerifiedTokenSchema.safeParse({
    token: inputToken,
    metadata,
  });
  const finalInterruption = checkInterruption(control);
  if (finalInterruption !== undefined) {
    return interruptionResult(
      "issuer",
      "Issuer verification",
      finalInterruption,
    );
  }
  if (!verifiedResult.success) {
    return issuerError(
      "INVALID_INPUT",
      "The issuer-verified token could not be represented safely.",
    );
  }
  return ok(verifiedResult.data);
}

function parseInput(
  input: unknown,
): Result<z.infer<typeof VerifyIssuerSignatureInputSchema>> {
  try {
    const result = VerifyIssuerSignatureInputSchema.safeParse(input);
    if (!result.success) {
      return issuerError(
        "INVALID_INPUT",
        "Issuer verification requires a DNS-verified token and optional Fetch, hostname resolver, signal, and timeout controls.",
      );
    }
    return ok(result.data);
  } catch (cause) {
    return issuerError(
      "INVALID_INPUT",
      "Issuer verification input could not be read safely.",
      cause,
    );
  }
}

async function fetchJsonDocument({
  control,
  fetch,
  url,
  kind,
  resolveHost,
  resolveHostTimeoutMs,
  timeoutMs,
}: {
  control: RequestControl;
  fetch: FetchFunction;
  url: string;
  kind: DocumentKind;
  resolveHost: ResolveHost;
  resolveHostTimeoutMs: number | null;
  timeoutMs: number | null;
}): Promise<Result<unknown>> {
  const target = safeHttpsUrl(valueWithoutAsciiControls(url));
  if (target === undefined) {
    return documentError(
      kind,
      kind === "metadata"
        ? "metadata target is not a permitted issuer-bound HTTPS URL."
        : "JWKS target is not a permitted HTTPS URL.",
    );
  }

  const resolutionResult = await resolveNetworkTarget(
    control,
    resolveHostTimeoutMs,
    resolveHost,
    target.hostname,
    kind,
  );
  if (!resolutionResult.ok) return resolutionResult;

  const controlled = await runControlledOperation(
    control,
    timeoutMs,
    async (signal): Promise<Result<unknown>> => {
      const responseValue = await fetch(url, {
        method: "GET",
        redirect: "error",
        credentials: "omit",
        signal,
      });
      signal.throwIfAborted();
      let responseResult: z.ZodSafeParseResult<
        z.infer<typeof FetchResponseSchema>
      >;
      try {
        responseResult = FetchResponseSchema.safeParse(responseValue);
      } catch (cause) {
        return fetchError(
          kind,
          `${kind} Fetch returned an unreadable response.`,
          cause,
        );
      }
      if (!responseResult.success) {
        return fetchError(kind, `${kind} Fetch returned an invalid response.`);
      }
      const response = responseResult.data;
      if (response.redirected) {
        return documentError(kind, `${kind} response must not be redirected.`);
      }
      if (
        response.url !== "" &&
        safeHttpsUrl(valueWithoutAsciiControls(response.url))?.href !==
          target.href
      ) {
        return documentError(
          kind,
          `${kind} was returned from an unsafe redirect URL.`,
        );
      }
      if (!response.ok) {
        return fetchError(
          kind,
          `${kind} request failed with HTTP status ${String(response.status)}.`,
        );
      }
      try {
        signal.throwIfAborted();
        return ok(await Reflect.apply(response.json, responseValue, []));
      } catch (cause) {
        if (signal.aborted) throw cause;
        // JSON parser messages can contain response text, so do not expose the cause.
        return documentError(
          kind,
          `${kind} response did not contain valid JSON.`,
        );
      }
    },
  );
  if (!controlled.ok) {
    if ("interruption" in controlled) {
      return interruptionResult(
        "issuer",
        `${kind} request`,
        controlled.interruption,
      );
    }
    return fetchError(kind, `${kind} could not be fetched.`, controlled.cause);
  }
  return controlled.value;
}

function parseMetadata(
  value: unknown,
  expectedIssuerOrigin: string,
): Result<IssuerMetadata> {
  let result: z.ZodSafeParseResult<IssuerMetadata>;
  try {
    result = IssuerMetadataSchema.safeParse(value);
  } catch {
    return issuerError(
      "METADATA_INVALID",
      "Issuer metadata could not be read safely.",
    );
  }

  if (!result.success) {
    return issuerError(
      "METADATA_INVALID",
      "Issuer metadata does not match the required schema.",
    );
  }

  if (result.data.issuer !== expectedIssuerOrigin) {
    return issuerError(
      "METADATA_INVALID",
      "The metadata issuer does not match the delegated issuer.",
    );
  }

  if (
    safeHttpsUrl(valueWithoutAsciiControls(result.data.issuance_endpoint)) ===
      undefined ||
    safeHttpsUrl(valueWithoutAsciiControls(result.data.jwks_uri)) === undefined
  ) {
    return issuerError(
      "METADATA_INVALID",
      "Issuer metadata endpoints must be permitted HTTPS URLs.",
    );
  }

  return ok(result.data);
}

function parseJwks(value: unknown): Result<JsonWebKeySet> {
  try {
    const result = JsonWebKeySetSchema.safeParse(value);
    if (!result.success) {
      return issuerError(
        "JWKS_INVALID",
        "The issuer JWKS does not match the required schema.",
      );
    }
    return ok(result.data);
  } catch {
    return issuerError(
      "JWKS_INVALID",
      "The issuer JWKS could not be read safely.",
    );
  }
}

function safeHttpsUrl(value: string | undefined): URL | undefined {
  if (value === undefined) return undefined;
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" ||
      url.username !== "" ||
      url.password !== "" ||
      url.port !== ""
    ) {
      return undefined;
    }
    if (!isSafeNetworkHostname(url.hostname)) return undefined;
    return url;
  } catch {
    return undefined;
  }
}

function valueWithoutAsciiControls(value: string): string | undefined {
  return containsAsciiWhitespaceOrControl(value) ? undefined : value;
}

async function resolveNetworkTarget(
  control: RequestControl,
  timeoutMs: number | null,
  resolveHost: ResolveHost,
  hostname: string,
  kind: DocumentKind,
): Promise<Result<void>> {
  const controlled = await runControlledOperation(control, timeoutMs, () =>
    resolveHost(hostname),
  );
  if (!controlled.ok) {
    if ("interruption" in controlled) {
      return interruptionResult(
        "issuer",
        `${kind} target hostname resolution`,
        controlled.interruption,
      );
    }
    return fetchError(
      kind,
      `${kind} target hostname could not be resolved.`,
      controlled.cause,
    );
  }

  const validation = validateResolvedAddresses(controlled.value);
  const validationInterruption = checkInterruption(control);
  if (validationInterruption !== undefined) {
    return interruptionResult(
      "issuer",
      `${kind} target hostname resolution`,
      validationInterruption,
    );
  }
  if (!validation.ok) {
    return documentError(
      kind,
      `${kind} target did not resolve exclusively to globally reachable addresses.`,
    );
  }
  return ok(undefined);
}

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

  return ok({
    token: preflightResult.value,
    issuer: supplied.issuer,
  });
}

function safeDeepStrictEqual(
  left: unknown,
  right: unknown,
  message: string,
): Result<boolean> {
  try {
    return ok(isDeepStrictEqual(left, right));
  } catch (cause) {
    return issuerError("INVALID_INPUT", message, cause);
  }
}

async function verifyEvtSignature(
  compactEvt: string,
  algorithm: string,
  keyId: string | undefined,
  jwks: JsonWebKeySet,
): Promise<Result<void>> {
  const matchingKeys = jwks.keys.filter((jwk) =>
    matchesEvtHeader(jwk, algorithm, keyId),
  );
  if (matchingKeys.length === 0) {
    return issuerError(
      "EVT_SIGNATURE_INVALID",
      "No issuer key matches the EVT protected header.",
    );
  }
  if (matchingKeys.length > MAXIMUM_MATCHING_KEYS) {
    return issuerError(
      "JWKS_INVALID",
      `More than ${String(MAXIMUM_MATCHING_KEYS)} issuer keys matched the EVT header.`,
    );
  }

  const importedKeys: Awaited<ReturnType<typeof importJWK>>[] = [];
  for (const jwk of matchingKeys) {
    try {
      importedKeys.push(await importJWK(toJoseJwk(jwk), algorithm));
    } catch (cause) {
      return issuerError(
        "JWKS_INVALID",
        "A matching issuer JWK contains invalid cryptographic key material.",
        cause,
      );
    }
  }

  for (const key of importedKeys) {
    try {
      await compactVerify(compactEvt, key, { algorithms: [algorithm] });
      return ok(undefined);
    } catch (cause) {
      if (cause instanceof errors.JWSSignatureVerificationFailed) continue;
      return issuerError(
        "JWKS_INVALID",
        "A matching issuer key could not be used safely.",
        cause,
      );
    }
  }

  return issuerError(
    "EVT_SIGNATURE_INVALID",
    "No matching issuer key verified the EVT signature.",
  );
}

function matchesEvtHeader(
  jwk: PublicJwk,
  algorithm: string,
  keyId: string | undefined,
): boolean {
  return (
    isAlgorithmCompatibleJwk(jwk, algorithm) &&
    (keyId === undefined || jwk.kid === keyId) &&
    (jwk.alg === undefined || jwk.alg === algorithm) &&
    (jwk.use === undefined || jwk.use === "sig") &&
    (jwk.key_ops === undefined || jwk.key_ops.includes("verify"))
  );
}

function fetchError(
  kind: DocumentKind,
  message: string,
  cause?: unknown,
): Result<never> {
  return issuerError(
    kind === "metadata" ? "METADATA_FETCH_FAILED" : "JWKS_FETCH_FAILED",
    message,
    cause,
  );
}

function documentError(kind: DocumentKind, message: string): Result<never> {
  return issuerError(
    kind === "metadata" ? "METADATA_INVALID" : "JWKS_INVALID",
    message,
  );
}

function issuerError(
  code:
    | "INVALID_INPUT"
    | "METADATA_FETCH_FAILED"
    | "METADATA_INVALID"
    | "JWKS_FETCH_FAILED"
    | "JWKS_INVALID"
    | "ALGORITHM_UNSUPPORTED"
    | "EVT_SIGNATURE_INVALID",
  message: string,
  cause?: unknown,
): Result<never> {
  return err({
    stage: "issuer",
    code,
    message,
    ...(cause === undefined ? {} : { cause: errorCause(cause) }),
  });
}

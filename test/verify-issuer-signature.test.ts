import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { dnsLabel } from "./helpers/property-arbitraries.js";
import { generateKeyPair, exportJWK } from "jose";
import { parseToken } from "../src/parse-token.js";
import { preflightKeyBinding } from "../src/preflight-key-binding.js";
import { createRequestControl } from "../src/request-control.js";
import type { Result, VerificationErrorCode } from "../src/result.js";
import type { DnsVerifiedToken, PublicJwk } from "../src/schemas.js";
import {
  DnsVerifiedTokenSchema,
  normalizeDefaultLookupAddresses,
  PublicJwkSchema,
} from "../src/schemas.js";
import { validateExpectedValues } from "../src/validate-expected-values.js";
import {
  canonicalIssuer,
  verifyDnsDelegation,
} from "../src/verify-dns-delegation.js";
import {
  verifyIssuerSignature as verifyIssuerSignatureImplementation,
  verifyIssuerSignatureWithControl,
} from "../src/verify-issuer-signature.js";
import {
  boundedDeferred,
  withinFixtureWatchdogs,
} from "./helpers/bounded-deferred.js";
import { assertVerificationError } from "./helpers/assert-result.js";
import { createFetchFixture } from "./helpers/network-fixture.js";
import {
  createTokenFixture,
  type TokenFixtureOptions,
} from "./helpers/token-fixture.js";

const nowEpochSeconds = 1_800_000_000;
const metadataUrl =
  "https://accounts.example.com/.well-known/email-verification";
const jwksUrl = "https://keys.accounts.example.com/email-verification/jwks";
const secureFetchInit = {
  method: "GET",
  redirect: "error",
  credentials: "omit",
};
const issuerAlgorithms = [
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
  "Ed25519",
] as const;

function assertSecureFetchInit(init: RequestInit | undefined): void {
  assert.equal(init?.method, secureFetchInit.method);
  assert.equal(init.redirect, secureFetchInit.redirect);
  assert.equal(init.credentials, secureFetchInit.credentials);
  assert.equal(init.signal instanceof AbortSignal, true);
}

function publicResolveHost(): Promise<
  readonly { address: string; family: 4 | 6 }[]
> {
  return Promise.resolve([{ address: "8.8.8.8", family: 4 }]);
}

function verifyIssuerSignature(input: unknown) {
  try {
    if (typeof input !== "object" || input === null) {
      return verifyIssuerSignatureImplementation(input);
    }
    return verifyIssuerSignatureImplementation({
      resolveHost: publicResolveHost,
      ...input,
    });
  } catch {
    return verifyIssuerSignatureImplementation(input);
  }
}

function metadata(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    issuer: "https://accounts.example.com",
    issuance_endpoint: "https://accounts.example.com/email-verification/issue",
    jwks_uri: jwksUrl,
    signing_alg_values_supported: ["EdDSA"],
    ...overrides,
  };
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function responseWithUrl(value: unknown, url: string): Response {
  const response = jsonResponse(value);
  Object.defineProperty(response, "url", { value: url });
  return response;
}

function redirectedResponse(value: unknown, url: string): Response {
  const response = responseWithUrl(value, url);
  Object.defineProperty(response, "redirected", { value: true });
  return response;
}

async function createDnsVerifiedFixture(options: TokenFixtureOptions = {}) {
  const fixture = await createTokenFixture(options);
  const token = await createDnsVerifiedToken(fixture.token, {
    email: fixture.email,
    nonce: fixture.nonce,
    audience: fixture.audience,
  });
  return { fixture, token };
}

async function createExtensionFixture() {
  const fixture = await createTokenFixture();
  const rebuilt = await fixture.rebuildToken({
    evtPayload: {
      iss: fixture.issuer,
      iat: fixture.evtIssuedAt,
      cnf: { jwk: fixture.holderPublicJwk },
      email: fixture.email,
      email_verified: true,
      example_extension: { value: "signed" },
    },
  });
  return {
    fixture,
    token: await createDnsVerifiedToken(rebuilt.token, fixture),
  };
}

async function createDnsVerifiedToken(
  compactToken: string,
  expected: { email: string; nonce: string; audience: string },
): Promise<DnsVerifiedToken> {
  const parsed = await parseToken(compactToken);
  assert.equal(parsed.ok, true);
  const validated = validateExpectedValues({
    ...expected,
    token: parsed.value,
    now: () => nowEpochSeconds * 1_000,
  });
  assert.equal(validated.ok, true);
  const preflight = await preflightKeyBinding({ token: validated.value });
  assert.equal(preflight.ok, true);
  const delegated = await verifyDnsDelegation({
    token: preflight.value,
    resolveTxt: () => {
      const issuer = canonicalIssuer(parsed.value.evt.claims.iss);
      assert.equal(issuer.ok, true);
      return Promise.resolve([[`iss=${issuer.value}`]]);
    },
  });
  assert.equal(delegated.ok, true);
  return delegated.value;
}

function validRoutes(issuerPublicJwk: PublicJwk) {
  return {
    [metadataUrl]: () => jsonResponse(metadata()),
    [jwksUrl]: () => jsonResponse({ keys: [issuerPublicJwk] }),
  };
}

void it("verifies generated JWKS permutations and rejects missing signing keys", async () => {
  const identified = await createDnsVerifiedFixture();
  const unidentified = await createDnsVerifiedFixture({ includeEvtKid: false });
  const wrongKeys: PublicJwk[] = [];
  for (let index = 0; index < 3; index += 1) {
    const pair = await generateKeyPair("Ed25519", { extractable: true });
    wrongKeys.push(
      PublicJwkSchema.parse({
        ...(await exportJWK(pair.publicKey)),
        kid: "issuer-key",
        alg: "EdDSA",
      }),
    );
  }
  await fc.assert(
    fc.asyncProperty(
      fc.shuffledSubarray([0, 1, 2, 3, 4], { minLength: 5, maxLength: 5 }),
      fc.boolean(),
      dnsLabel,
      async (order, includeEvtKid, label) => {
        const { fixture, token } = includeEvtKid ? identified : unidentified;
        const irrelevant = PublicJwkSchema.parse({
          kty: "RSA",
          n: "AQ",
          e: "AQAB",
          kid: label,
        });
        const candidates = [fixture.issuerPublicJwk, ...wrongKeys, irrelevant];
        const keys = order.map((index) => candidates[index]);
        const network = createFetchFixture({
          [metadataUrl]: () => jsonResponse(metadata()),
          [jwksUrl]: () => jsonResponse({ keys }),
        });
        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });
        assert.equal(result.ok, true);
        assert.deepEqual(result.value.token, token);
        assert.deepEqual(network.calls, [metadataUrl, jwksUrl]);
        const missing = createFetchFixture({
          [metadataUrl]: () => jsonResponse(metadata()),
          [jwksUrl]: () =>
            jsonResponse({
              keys: keys.filter((key) => key !== fixture.issuerPublicJwk),
            }),
        });
        assertVerificationError(
          await verifyIssuerSignature({ token, fetch: missing.fetch }),
          {
            stage: "issuer",
            code: "EVT_SIGNATURE_INVALID",
          },
        );
      },
    ),
    { ...propertyParameters, numRuns: 100 },
  );
});

function assertIssuerError(
  result: Result<unknown>,
  code: VerificationErrorCode,
): void {
  assert.equal(result.ok, false);
  assert.equal(result.error.stage, "issuer");
  assert.equal(result.error.code, code);
}

type IssuerDocumentKind = "metadata" | "JWKS";

function documentValue(kind: IssuerDocumentKind, issuerPublicJwk: PublicJwk) {
  return kind === "metadata" ? metadata() : { keys: [issuerPublicJwk] };
}

function documentUrl(kind: IssuerDocumentKind): string {
  return kind === "metadata" ? metadataUrl : jwksUrl;
}

function documentRoutes(
  kind: IssuerDocumentKind,
  issuerPublicJwk: PublicJwk,
  route: unknown,
): Record<string, unknown> {
  return {
    [metadataUrl]: kind === "metadata" ? route : () => jsonResponse(metadata()),
    [jwksUrl]:
      kind === "JWKS" ? route : () => jsonResponse({ keys: [issuerPublicJwk] }),
  };
}

function assertDocumentError(
  result: Result<unknown>,
  kind: IssuerDocumentKind,
  category: "fetch" | "invalid",
  messageFragment: RegExp,
  cause: "present" | "absent" = "absent",
): void {
  assertVerificationError(result, {
    stage: "issuer",
    code:
      kind === "metadata"
        ? category === "fetch"
          ? "METADATA_FETCH_FAILED"
          : "METADATA_INVALID"
        : category === "fetch"
          ? "JWKS_FETCH_FAILED"
          : "JWKS_INVALID",
    cause,
  });
  assert.match(result.error.message, messageFragment);
}

function mutateCompactPart(
  compact: string,
  partIndex: number,
  mutate: (value: string) => string,
): string {
  const parts = compact.split(".");
  const part = parts[partIndex];
  if (part === undefined) assert.fail("Compact token part is missing.");
  parts[partIndex] = mutate(part);
  return parts.join(".");
}

function rejectWith(reason: unknown) {
  return {
    then(_resolve: unknown, reject: (rejection: unknown) => void) {
      reject(reason);
    },
  };
}

function requestUrl(input: string | URL | Request): string {
  return typeof input === "string"
    ? input
    : input instanceof URL
      ? input.href
      : input.url;
}

void describe("verifyIssuerSignature", () => {
  void it("fetches metadata then JWKS and verifies the EVT signature", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
    assert.deepEqual(network.calls, [metadataUrl, jwksUrl]);
    assert.equal(network.inits.length, 2);
    for (const init of network.inits) assertSecureFetchInit(init);
    assert.equal(network.signals.length, 2);
    for (const signal of network.signals) {
      assert.equal(signal instanceof AbortSignal, true);
    }
    assert.deepEqual(result.value.token, token);
    assert.deepEqual(result.value.metadata, metadata());
  });

  void it("rejects an already-aborted public request before revalidation or network access", async () => {
    const { token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    controller.abort("DO_NOT_EXPOSE");
    let resolveCalls = 0;
    let fetchCalls = 0;

    const result = await verifyIssuerSignature({
      token,
      signal: controller.signal,
      resolveHost: () => {
        resolveCalls += 1;
        return publicResolveHost();
      },
      fetch: () => {
        fetchCalls += 1;
        return Promise.resolve(jsonResponse(metadata()));
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "Issuer token preflight revalidation was aborted by the caller.",
    );
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
    assert.equal(resolveCalls, 0);
    assert.equal(fetchCalls, 0);
  });

  void it("applies an expired overall deadline to a valid internal issuer stage", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    let resolveCalls = 0;
    const control = createRequestControl({
      timeoutMs: 1,
      startedAt: performance.now() - 2,
    });

    const result = await verifyIssuerSignatureWithControl(
      {
        token,
        fetch: network.fetch,
        resolveHost: () => {
          resolveCalls += 1;
          return publicResolveHost();
        },
        resolveHostTimeoutMs: null,
        metadataFetchTimeoutMs: null,
        jwksFetchTimeoutMs: null,
      },
      control,
    );

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_TIMEOUT",
      cause: "absent",
    });
    assert.equal(result.error.message, "Issuer verification timed out.");
    assert.equal(resolveCalls, 0);
    assert.deepEqual(network.calls, []);
  });

  void it("uses secure Fetch options and invokes JSON on the original response", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();

    for (const kind of ["metadata", "JWKS"] as const) {
      let operationSignal: AbortSignal | null | undefined;
      const response = {
        ok: true,
        status: 200,
        url: documentUrl(kind),
        redirected: false,
        json(this: unknown, ...args: unknown[]) {
          assert.equal(this, response, kind);
          assert.deepEqual(args, [], kind);
          assert.equal(operationSignal instanceof AbortSignal, true, kind);
          return documentValue(kind, fixture.issuerPublicJwk);
        },
      };
      const network = createFetchFixture(
        documentRoutes(
          kind,
          fixture.issuerPublicJwk,
          (_input: string | URL | Request, init?: RequestInit) => {
            assertSecureFetchInit(init);
            operationSignal = init?.signal;
            return response;
          },
        ),
      );

      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assert.equal(result.ok, true, kind);
      assert.deepEqual(network.calls, [metadataUrl, jwksUrl], kind);
      const routeIndex = kind === "metadata" ? 0 : 1;
      assert.equal(network.signals[routeIndex], operationSignal, kind);
    }
  });

  void it("rejects non-function Fetch values before hostname resolution", async () => {
    const { token } = await createDnsVerifiedFixture();

    for (const fetch of [null, {}, "fetch", 1]) {
      let resolveCalls = 0;
      const result = await verifyIssuerSignature({
        token,
        fetch,
        resolveHost: () => {
          resolveCalls += 1;
          return publicResolveHost();
        },
      });

      assertVerificationError(result, {
        stage: "issuer",
        code: "INVALID_INPUT",
        cause: "absent",
      });
      assert.match(result.error.message, /requires a DNS-verified token/);
      assert.equal(resolveCalls, 0);
    }
  });

  void it("preserves Fetch failure causes and document identity", async () => {
    const { token } = await createDnsVerifiedFixture();
    const failures = [
      {
        name: "throws Error",
        cause: "present" as const,
        fail(): never {
          throw new Error("Fetch threw");
        },
      },
      {
        name: "rejects Error",
        cause: "present" as const,
        fail: () => Promise.reject(new Error("Fetch rejected")),
      },
      {
        name: "throws undefined",
        cause: "absent" as const,
        fail(): never {
          // eslint-disable-next-line @typescript-eslint/only-throw-error -- verifies optional-cause omission for hostile dependencies
          throw undefined;
        },
      },
      {
        name: "rejects undefined",
        cause: "absent" as const,
        // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- verifies optional-cause omission for hostile dependencies
        fail: () => Promise.reject(undefined),
      },
    ];

    for (const kind of ["metadata", "JWKS"] as const) {
      for (const failure of failures) {
        const calls: string[] = [];
        const result = await verifyIssuerSignature({
          token,
          fetch: (input: string | URL | Request) => {
            const url = requestUrl(input);
            calls.push(url);
            if (kind === "metadata" || url === jwksUrl) return failure.fail();
            return Promise.resolve(jsonResponse(metadata()));
          },
        });

        assertDocumentError(
          result,
          kind,
          "fetch",
          /could not be fetched/,
          failure.cause,
        );
        assert.deepEqual(
          calls,
          kind === "metadata" ? [metadataUrl] : [metadataUrl, jwksUrl],
          failure.name,
        );
      }
    }
  });

  void it("validates metadata and JWKS response shapes before reading JSON", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const invalidResponses = [
      { name: "non-function JSON", override: { json: null } },
      { name: "non-boolean ok", override: { ok: "true" } },
      { name: "negative status", override: { status: -1 } },
      { name: "fractional status", override: { status: 200.5 } },
      { name: "excessive status", override: { status: 600 } },
      { name: "non-string URL", override: { url: new URL(metadataUrl) } },
      { name: "non-boolean redirected", override: { redirected: 0 } },
    ] as const;

    for (const kind of ["metadata", "JWKS"] as const) {
      for (const testCase of invalidResponses) {
        let jsonCalls = 0;
        const response = {
          ok: true,
          status: 200,
          url: documentUrl(kind),
          redirected: false,
          json: () => {
            jsonCalls += 1;
            return documentValue(kind, fixture.issuerPublicJwk);
          },
          ...testCase.override,
        };
        const network = createFetchFixture(
          documentRoutes(kind, fixture.issuerPublicJwk, response),
        );

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assertDocumentError(
          result,
          kind,
          "fetch",
          /returned an invalid response/,
        );
        assert.equal(jsonCalls, 0, `${kind}: ${testCase.name}`);
        assert.deepEqual(
          network.calls,
          kind === "metadata" ? [metadataUrl] : [metadataUrl, jwksUrl],
          `${kind}: ${testCase.name}`,
        );
      }

      for (const thrown of [new Error("response unavailable"), undefined]) {
        const response: Record<string, unknown> = {};
        Object.defineProperty(response, "ok", {
          enumerable: true,
          get() {
            // eslint-disable-next-line @typescript-eslint/only-throw-error -- deliberately includes undefined
            throw thrown;
          },
        });
        const network = createFetchFixture(
          documentRoutes(kind, fixture.issuerPublicJwk, response),
        );

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assertDocumentError(
          result,
          kind,
          "fetch",
          /returned an unreadable response/,
          thrown === undefined ? "absent" : "present",
        );
      }
    }
  });

  void it("classifies status, redirect, and JSON failures for both documents", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();

    for (const kind of ["metadata", "JWKS"] as const) {
      const cases = [
        {
          name: "redirected",
          response: { redirected: true },
          category: "invalid",
          message: /must not be redirected/,
        },
        {
          name: "non-success",
          response: { ok: false, status: 503 },
          category: "fetch",
          message: /HTTP status 503/,
        },
      ] as const;

      for (const testCase of cases) {
        let jsonCalls = 0;
        const response = {
          ok: true,
          status: 200,
          url: documentUrl(kind),
          redirected: false,
          json: () => {
            jsonCalls += 1;
            return documentValue(kind, fixture.issuerPublicJwk);
          },
          ...testCase.response,
        };
        const network = createFetchFixture(
          documentRoutes(kind, fixture.issuerPublicJwk, response),
        );

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assertDocumentError(result, kind, testCase.category, testCase.message);
        assert.equal(jsonCalls, 0, `${kind}: ${testCase.name}`);
      }

      for (const jsonFailure of [
        () => {
          throw new Error("DO_NOT_EXPOSE_SYNC_BODY");
        },
        () => Promise.reject(new Error("DO_NOT_EXPOSE_ASYNC_BODY")),
      ]) {
        const response = {
          ok: true,
          status: 200,
          url: documentUrl(kind),
          redirected: false,
          json: jsonFailure,
        };
        const network = createFetchFixture(
          documentRoutes(kind, fixture.issuerPublicJwk, response),
        );

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assertDocumentError(
          result,
          kind,
          "invalid",
          /did not contain valid JSON/,
        );
        assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
      }
    }
  });

  void it("does not follow redirects and rejects redirected response wrappers", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const redirectCalls: { input: unknown; init: unknown }[] = [];
    const redirectResult = await verifyIssuerSignature({
      token,
      fetch: (input: unknown, init: unknown) => {
        redirectCalls.push({ input, init });
        throw new Error("redirect blocked");
      },
    });

    assertIssuerError(redirectResult, "METADATA_FETCH_FAILED");
    assert.deepEqual(
      redirectCalls.map(({ input }) => input),
      [metadataUrl],
    );
    assertSecureFetchInit(redirectCalls[0]?.init as RequestInit | undefined);

    const metadataRedirect = await verifyIssuerSignature({
      token,
      fetch: () => Promise.resolve(redirectedResponse(metadata(), metadataUrl)),
    });
    assertIssuerError(metadataRedirect, "METADATA_INVALID");

    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        redirectedResponse({ keys: [fixture.issuerPublicJwk] }, jwksUrl),
    });
    const jwksRedirect = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });
    assertIssuerError(jwksRedirect, "JWKS_INVALID");
    assert.deepEqual(network.calls, [metadataUrl, jwksUrl]);
  });

  void it("times out each issuer external operation and starts no later work", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const cases = [
      {
        name: "metadata hostname resolution",
        options: { resolveHostTimeoutMs: 1 },
        stall: "metadata resolve",
      },
      {
        name: "metadata Fetch",
        options: { metadataFetchTimeoutMs: 1 },
        stall: "metadata fetch",
      },
      {
        name: "metadata body",
        options: { metadataFetchTimeoutMs: 1 },
        stall: "metadata body",
      },
      {
        name: "JWKS hostname resolution",
        options: { resolveHostTimeoutMs: 1 },
        stall: "JWKS resolve",
      },
      {
        name: "JWKS Fetch",
        options: { jwksFetchTimeoutMs: 1 },
        stall: "JWKS fetch",
      },
      {
        name: "JWKS body",
        options: { jwksFetchTimeoutMs: 1 },
        stall: "JWKS body",
      },
    ] as const;

    for (const testCase of cases) {
      const resolveCalls: string[] = [];
      const fetchCalls: string[] = [];
      const deferreds: { cleanup(): void; fallbackReached(): boolean }[] = [];
      let markStarted!: () => void;
      const callbackStarted = new Promise<void>((resolve) => {
        markStarted = resolve;
      });
      const makePending = <T>(fallback: T) => {
        const deferred = boundedDeferred(fallback, 250);
        deferreds.push(deferred);
        return deferred;
      };
      let result: Result<unknown>;
      try {
        const resolveHost = (hostname: string) => {
          resolveCalls.push(hostname);
          if (
            testCase.stall === "metadata resolve" ||
            (testCase.stall === "JWKS resolve" && resolveCalls.length === 2)
          ) {
            markStarted();
            return makePending([{ address: "8.8.8.8", family: 4 }]).promise;
          }
          return publicResolveHost();
        };
        const fetch = (input: string | URL | Request) => {
          const url = requestUrl(input);
          fetchCalls.push(url);
          if (
            testCase.stall === "metadata fetch" ||
            (testCase.stall === "JWKS fetch" && url === jwksUrl)
          ) {
            markStarted();
            return makePending(
              url === metadataUrl
                ? jsonResponse(metadata())
                : jsonResponse({ keys: [fixture.issuerPublicJwk] }),
            ).promise;
          }
          if (url === metadataUrl) {
            return Promise.resolve({
              ok: true,
              status: 200,
              url: metadataUrl,
              redirected: false,
              json: () => {
                if (testCase.stall === "metadata body") {
                  markStarted();
                  return makePending(metadata()).promise;
                }
                return Promise.resolve(metadata());
              },
            });
          }
          return Promise.resolve({
            ok: true,
            status: 200,
            url: jwksUrl,
            redirected: false,
            json: () => {
              if (testCase.stall === "JWKS body") {
                markStarted();
                return makePending({ keys: [fixture.issuerPublicJwk] }).promise;
              }
              return Promise.resolve({ keys: [fixture.issuerPublicJwk] });
            },
          });
        };

        const pending = verifyIssuerSignature({
          token,
          resolveHost,
          fetch,
          ...testCase.options,
        });
        result = await withinFixtureWatchdogs(callbackStarted, pending, 1_000);
      } finally {
        for (const deferred of deferreds) deferred.cleanup();
      }

      assertVerificationError(result, {
        stage: "issuer",
        code: "REQUEST_TIMEOUT",
        cause: "absent",
      });
      const operation = testCase.stall.includes("resolve")
        ? `${testCase.stall.startsWith("metadata") ? "metadata" : "JWKS"} target hostname resolution`
        : `${testCase.stall.startsWith("metadata") ? "metadata" : "JWKS"} request`;
      assert.match(result.error.message, new RegExp(operation));
      assert.ok(deferreds.every((deferred) => !deferred.fallbackReached()));
      assert.equal(JSON.stringify(result).includes(testCase.name), false);
      const expectedResolveCalls = testCase.stall.startsWith("metadata")
        ? ["accounts.example.com"]
        : ["accounts.example.com", "keys.accounts.example.com"];
      const expectedFetchCalls =
        testCase.stall === "metadata resolve"
          ? []
          : testCase.stall.startsWith("metadata") ||
              testCase.stall === "JWKS resolve"
            ? [metadataUrl]
            : [metadataUrl, jwksUrl];
      assert.deepEqual(resolveCalls, expectedResolveCalls, testCase.name);
      assert.deepEqual(fetchCalls, expectedFetchCalls, testCase.name);
    }
  });

  void it("lets the caller controller abort each issuer external operation", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const stalls = [
      "metadata resolve",
      "metadata fetch",
      "metadata body",
      "JWKS resolve",
      "JWKS fetch",
      "JWKS body",
    ] as const;

    for (const stall of stalls) {
      const controller = new AbortController();
      const resolveCalls: string[] = [];
      const fetchCalls: string[] = [];
      const deferreds: { cleanup(): void; fallbackReached(): boolean }[] = [];
      let markStarted!: () => void;
      const callbackStarted = new Promise<void>((resolve) => {
        markStarted = resolve;
      });
      const makePending = <T>(fallback: T) => {
        const deferred = boundedDeferred(fallback, 250);
        deferreds.push(deferred);
        controller.abort("DO_NOT_EXPOSE");
        return deferred.promise;
      };
      let fetchSignal: AbortSignal | null | undefined;
      let result: Result<unknown>;
      try {
        const resolveHost = (hostname: string) => {
          resolveCalls.push(hostname);
          if (
            stall === "metadata resolve" ||
            (stall === "JWKS resolve" && resolveCalls.length === 2)
          ) {
            markStarted();
            return makePending([{ address: "8.8.8.8", family: 4 }]);
          }
          return publicResolveHost();
        };
        const fetch = (input: string | URL | Request, init?: RequestInit) => {
          const url = requestUrl(input);
          fetchCalls.push(url);
          fetchSignal = init?.signal;
          if (
            stall === "metadata fetch" ||
            (stall === "JWKS fetch" && url === jwksUrl)
          ) {
            markStarted();
            return makePending(
              url === metadataUrl
                ? jsonResponse(metadata())
                : jsonResponse({ keys: [fixture.issuerPublicJwk] }),
            );
          }
          if (url === metadataUrl) {
            return Promise.resolve({
              ok: true,
              status: 200,
              url: metadataUrl,
              redirected: false,
              json: () => {
                if (stall === "metadata body") {
                  markStarted();
                  return makePending(metadata());
                }
                return Promise.resolve(metadata());
              },
            });
          }
          return Promise.resolve({
            ok: true,
            status: 200,
            url: jwksUrl,
            redirected: false,
            json: () => {
              if (stall === "JWKS body") {
                markStarted();
                return makePending({ keys: [fixture.issuerPublicJwk] });
              }
              return Promise.resolve({ keys: [fixture.issuerPublicJwk] });
            },
          });
        };

        const pending = verifyIssuerSignature({
          token,
          signal: controller.signal,
          resolveHostTimeoutMs: null,
          metadataFetchTimeoutMs: null,
          jwksFetchTimeoutMs: null,
          resolveHost,
          fetch,
        });
        result = await withinFixtureWatchdogs(callbackStarted, pending, 1_000);
      } finally {
        for (const deferred of deferreds) deferred.cleanup();
      }

      assertVerificationError(result, {
        stage: "issuer",
        code: "REQUEST_ABORTED",
        cause: "absent",
      });
      const operation = stall.includes("resolve")
        ? `${stall.startsWith("metadata") ? "metadata" : "JWKS"} target hostname resolution`
        : `${stall.startsWith("metadata") ? "metadata" : "JWKS"} request`;
      assert.match(result.error.message, new RegExp(operation));
      assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
      assert.ok(deferreds.every((deferred) => !deferred.fallbackReached()));
      if (stall.includes("fetch") || stall.includes("body")) {
        assert.equal(fetchSignal instanceof AbortSignal, true, stall);
        assert.equal(fetchSignal?.aborted, true, stall);
      }
      const expectedResolveCalls = stall.startsWith("metadata")
        ? ["accounts.example.com"]
        : ["accounts.example.com", "keys.accounts.example.com"];
      const expectedFetchCalls =
        stall === "metadata resolve"
          ? []
          : stall.startsWith("metadata") || stall === "JWKS resolve"
            ? [metadataUrl]
            : [metadataUrl, jwksUrl];
      assert.deepEqual(resolveCalls, expectedResolveCalls, stall);
      assert.deepEqual(fetchCalls, expectedFetchCalls, stall);
    }
  });

  void it("honours cancellation while building the issuer-verified token", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    const issuer = token.issuer;
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () => {
        // The next read of the issuer is during output validation.
        Object.defineProperty(token, "issuer", {
          get() {
            controller.abort();
            return issuer;
          },
        });
        return jsonResponse({ keys: [fixture.issuerPublicJwk] });
      },
    });

    const result = await verifyIssuerSignatureWithControl(
      {
        token,
        fetch: network.fetch,
        resolveHost: publicResolveHost,
        resolveHostTimeoutMs: null,
        metadataFetchTimeoutMs: null,
        jwksFetchTimeoutMs: null,
      },
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
    );

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "Issuer verification was aborted by the caller.",
    );
    assert.deepEqual(network.calls, [metadataUrl, jwksUrl]);
  });

  void it("reports caller cancellation during real EVT signature verification", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    const routes = validRoutes(fixture.issuerPublicJwk);
    routes[jwksUrl] = () => {
      const response = jsonResponse({ keys: [fixture.issuerPublicJwk] });
      Object.defineProperty(response, "json", {
        value: () => {
          setImmediate(() => {
            controller.abort("DO_NOT_EXPOSE");
          });
          return Promise.resolve({ keys: [fixture.issuerPublicJwk] });
        },
      });
      return response;
    };
    const network = createFetchFixture(routes);
    let resolveCalls = 0;

    const result = await verifyIssuerSignatureWithControl(
      {
        token,
        fetch: network.fetch,
        resolveHost: () => {
          resolveCalls += 1;
          return publicResolveHost();
        },
        resolveHostTimeoutMs: null,
        metadataFetchTimeoutMs: null,
        jwksFetchTimeoutMs: null,
      },
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
    );

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "EVT signature verification was aborted by the caller.",
    );
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
    assert.equal(resolveCalls, 2);
    assert.deepEqual(network.calls, [metadataUrl, jwksUrl]);
  });

  void it("actively aborts the signal while a response body is pending", async () => {
    const { token } = await createDnsVerifiedFixture();
    let fetchSignal: AbortSignal | null | undefined;
    let bodyObservedAbort = false;
    let deferred: ReturnType<typeof boundedDeferred<unknown>> | undefined;
    let markBodyStarted!: () => void;
    const bodyStarted = new Promise<void>((resolve) => {
      markBodyStarted = resolve;
    });

    let result: Result<unknown>;
    try {
      const pending = verifyIssuerSignature({
        token,
        metadataFetchTimeoutMs: 1,
        fetch: (_input: string | URL | Request, init?: RequestInit) => {
          fetchSignal = init?.signal;
          return Promise.resolve({
            ok: true,
            status: 200,
            url: metadataUrl,
            redirected: false,
            json: () => {
              markBodyStarted();
              fetchSignal?.addEventListener(
                "abort",
                () => {
                  bodyObservedAbort = true;
                },
                { once: true },
              );
              deferred = boundedDeferred(metadata(), 250);
              return deferred.promise;
            },
          });
        },
      });
      result = await withinFixtureWatchdogs(bodyStarted, pending, 1_000);
    } finally {
      deferred?.cleanup();
    }

    assertIssuerError(result, "REQUEST_TIMEOUT");
    assert.equal(fetchSignal?.aborted, true);
    assert.equal(bodyObservedAbort, true);
    assert.equal(deferred?.fallbackReached(), false);
  });

  void it("does not read a late response after the Fetch operation times out", async () => {
    const { token } = await createDnsVerifiedFixture();
    let markFetchStarted!: () => void;
    let jsonCalls = 0;
    let fetchSignal: AbortSignal | null | undefined;
    const deferreds: {
      resolve(value: Response): void;
      cleanup(): void;
      fallbackReached(): boolean;
    }[] = [];
    const fetchStarted = new Promise<void>((resolve) => {
      markFetchStarted = resolve;
    });

    try {
      const pending = verifyIssuerSignature({
        token,
        metadataFetchTimeoutMs: 1,
        fetch: (_input: string | URL | Request, init?: RequestInit) => {
          markFetchStarted();
          fetchSignal = init?.signal;
          const deferred = boundedDeferred<Response>(
            {
              ok: true,
              status: 200,
              url: metadataUrl,
              redirected: false,
              json: () => Promise.resolve(metadata()),
            } as Response,
            250,
          );
          deferreds.push(deferred);
          return deferred.promise;
        },
      });
      const result = await withinFixtureWatchdogs(fetchStarted, pending, 1_000);

      assertIssuerError(result, "REQUEST_TIMEOUT");
      assert.equal(fetchSignal?.aborted, true);
      const deferred = deferreds[0];
      if (deferred === undefined) assert.fail("Late Fetch did not start.");
      deferred.resolve({
        ok: true,
        status: 200,
        url: metadataUrl,
        redirected: false,
        json: () => {
          jsonCalls += 1;
          return Promise.resolve(metadata());
        },
      } as Response);
      await new Promise<void>((resolve) => {
        setImmediate(resolve);
      });
      assert.equal(jsonCalls, 0);
    } finally {
      for (const deferred of deferreds) deferred.cleanup();
    }
    assert.equal(deferreds.length, 1);
    assert.equal(
      deferreds.every((deferred) => !deferred.fallbackReached()),
      true,
    );
  });

  void it("stops before response access when Fetch aborts immediately before returning", async () => {
    const { token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    let responseReads = 0;
    let jsonCalls = 0;
    const response: Record<string, unknown> = {
      status: 200,
      url: metadataUrl,
      redirected: false,
      json: () => {
        jsonCalls += 1;
        return metadata();
      },
    };
    Object.defineProperty(response, "ok", {
      enumerable: true,
      get() {
        responseReads += 1;
        return true;
      },
    });
    const network = createFetchFixture({
      [metadataUrl]: (_input: string | URL | Request, init?: RequestInit) => {
        assert.equal(init?.signal instanceof AbortSignal, true);
        controller.abort("DO_NOT_EXPOSE");
        return response;
      },
    });

    const result = await verifyIssuerSignature({
      token,
      signal: controller.signal,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /metadata request was aborted/);
    assert.equal(responseReads, 0);
    assert.equal(jsonCalls, 0);
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("stops before JSON execution when response access aborts the operation", async () => {
    const { token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    let jsonCalls = 0;
    const response: Record<string, unknown> = {
      ok: true,
      status: 200,
      url: metadataUrl,
      redirected: false,
    };
    Object.defineProperty(response, "json", {
      enumerable: true,
      get() {
        controller.abort("DO_NOT_EXPOSE");
        return () => {
          jsonCalls += 1;
          return metadata();
        };
      },
    });
    const network = createFetchFixture({ [metadataUrl]: response });

    const result = await verifyIssuerSignature({
      token,
      signal: controller.signal,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /metadata request was aborted/);
    assert.equal(jsonCalls, 0);
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("prefers an abort raised while JSON starts over a body error", async () => {
    const { token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    const response = {
      ok: true,
      status: 200,
      url: metadataUrl,
      redirected: false,
      json() {
        controller.abort("DO_NOT_EXPOSE");
        throw new Error("DO_NOT_EXPOSE_BODY_ERROR");
      },
    };
    const network = createFetchFixture({ [metadataUrl]: response });

    const result = await verifyIssuerSignature({
      token,
      signal: controller.signal,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /metadata request was aborted/);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("keeps an unrelated AbortError classified as a metadata Fetch failure", async () => {
    const { token } = await createDnsVerifiedFixture();

    const result = await verifyIssuerSignature({
      token,
      fetch: () => Promise.reject(new DOMException("custom", "AbortError")),
    });

    assertIssuerError(result, "METADATA_FETCH_FAILED");
  });

  void it("prefers caller cancellation during issuer document schema reads", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();

    for (const documentKind of ["metadata", "JWKS"] as const) {
      const controller = new AbortController();
      const fetchCalls: string[] = [];
      const metadataDocument = metadata();
      if (documentKind === "metadata") {
        Object.defineProperty(
          metadataDocument,
          "signing_alg_values_supported",
          {
            enumerable: true,
            get() {
              controller.abort("DO_NOT_EXPOSE");
              return [];
            },
          },
        );
      }
      const jwksDocument: Record<string, unknown> = {};
      Object.defineProperty(jwksDocument, "keys", {
        enumerable: true,
        get() {
          if (documentKind === "JWKS") {
            controller.abort("DO_NOT_EXPOSE");
            return [];
          }
          return [fixture.issuerPublicJwk];
        },
      });

      const result = await verifyIssuerSignature({
        token,
        signal: controller.signal,
        fetch: (input: string | URL | Request) => {
          const url = requestUrl(input);
          fetchCalls.push(url);
          return Promise.resolve({
            ok: true,
            status: 200,
            url,
            redirected: false,
            json: () =>
              Promise.resolve(
                url === metadataUrl ? metadataDocument : jwksDocument,
              ),
          });
        },
      });

      assertVerificationError(result, {
        stage: "issuer",
        code: "REQUEST_ABORTED",
        cause: "absent",
      });
      assert.equal(
        result.error.message,
        `Issuer ${documentKind === "metadata" ? "metadata" : "JWKS"} processing was aborted by the caller.`,
      );
      assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
      assert.deepEqual(
        fetchCalls,
        documentKind === "metadata" ? [metadataUrl] : [metadataUrl, jwksUrl],
      );
    }
  });

  void it("accepts nullable issuer timeouts and rejects invalid request controls", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    const success = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
      resolveHostTimeoutMs: null,
      metadataFetchTimeoutMs: null,
      jwksFetchTimeoutMs: null,
    });
    assert.equal(success.ok, true);

    const invalidInputs = [
      { resolveHostTimeoutMs: 0 },
      { resolveHostTimeoutMs: 1.5 },
      { resolveHostTimeoutMs: Number.POSITIVE_INFINITY },
      { metadataFetchTimeoutMs: 0 },
      { metadataFetchTimeoutMs: 1.5 },
      { metadataFetchTimeoutMs: Number.POSITIVE_INFINITY },
      { jwksFetchTimeoutMs: 0 },
      { jwksFetchTimeoutMs: 1.5 },
      { jwksFetchTimeoutMs: Number.POSITIVE_INFINITY },
      { signal: {} },
    ];
    for (const invalidInput of invalidInputs) {
      const result = await verifyIssuerSignature({ token, ...invalidInput });
      assertIssuerError(result, "INVALID_INPUT");
    }
  });

  void it("resolves each target immediately before its Fetch call", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const events: string[] = [];
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));

    const result = await verifyIssuerSignature({
      token,
      resolveHost: (hostname: string) => {
        events.push(`resolve:${hostname}`);
        return publicResolveHost();
      },
      fetch: async (input: string | URL | Request, init?: RequestInit) => {
        const url =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.href
              : input.url;
        events.push(`fetch:${url}`);
        return network.fetch(input, init);
      },
    });

    assert.equal(result.ok, true);
    assert.deepEqual(events, [
      "resolve:accounts.example.com",
      `fetch:${metadataUrl}`,
      "resolve:keys.accounts.example.com",
      `fetch:${jwksUrl}`,
    ]);
  });

  void it("re-resolves the same hostname for each request", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const sameHostJwksUrl =
      "https://accounts.example.com/email-verification/jwks";
    const resolveCalls: string[] = [];
    const network = createFetchFixture({
      [metadataUrl]: () =>
        jsonResponse(metadata({ jwks_uri: sameHostJwksUrl })),
      [sameHostJwksUrl]: () =>
        jsonResponse({ keys: [fixture.issuerPublicJwk] }),
    });

    const result = await verifyIssuerSignature({
      token,
      resolveHost: (hostname: string) => {
        resolveCalls.push(hostname);
        return publicResolveHost();
      },
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
    assert.deepEqual(resolveCalls, [
      "accounts.example.com",
      "accounts.example.com",
    ]);
  });

  void it("contains resolver failures and stops before the affected Fetch", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const failures: unknown[] = [
      new Error("DNS unavailable"),
      "resolver rejected",
      { code: "ETIMEOUT" },
    ];

    for (const failure of failures) {
      let fetchCalls = 0;
      const metadataResult = await verifyIssuerSignature({
        token,
        resolveHost: () => rejectWith(failure),
        fetch: () => {
          fetchCalls += 1;
          return Promise.resolve(jsonResponse(metadata()));
        },
      });
      assertIssuerError(metadataResult, "METADATA_FETCH_FAILED");
      assert.equal(fetchCalls, 0);
    }

    let resolutions = 0;
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    const jwksResult = await verifyIssuerSignature({
      token,
      resolveHost: () => {
        resolutions += 1;
        return resolutions === 1
          ? publicResolveHost()
          : rejectWith("JWKS resolution failed");
      },
      fetch: network.fetch,
    });
    assertIssuerError(jwksResult, "JWKS_FETCH_FAILED");
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("preserves resolver causes and document identity for both targets", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const failures = [
      {
        name: "throws Error",
        cause: "present" as const,
        fail(): never {
          throw new Error("resolver threw");
        },
      },
      {
        name: "rejects Error",
        cause: "present" as const,
        fail: () => Promise.reject(new Error("resolver rejected")),
      },
      {
        name: "throws undefined",
        cause: "absent" as const,
        fail(): never {
          // eslint-disable-next-line @typescript-eslint/only-throw-error -- verifies optional-cause omission for hostile dependencies
          throw undefined;
        },
      },
      {
        name: "rejects undefined",
        cause: "absent" as const,
        // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- verifies optional-cause omission for hostile dependencies
        fail: () => Promise.reject(undefined),
      },
    ];

    for (const kind of ["metadata", "JWKS"] as const) {
      for (const failure of failures) {
        let resolveCalls = 0;
        const network = createFetchFixture(
          validRoutes(fixture.issuerPublicJwk),
        );
        const result = await verifyIssuerSignature({
          token,
          resolveHost: () => {
            resolveCalls += 1;
            if (kind === "metadata" || resolveCalls === 2) {
              return failure.fail();
            }
            return publicResolveHost();
          },
          fetch: network.fetch,
        });

        assertDocumentError(
          result,
          kind,
          "fetch",
          /target hostname could not be resolved/,
          failure.cause,
        );
        assert.equal(resolveCalls, kind === "metadata" ? 1 : 2, failure.name);
        assert.deepEqual(
          network.calls,
          kind === "metadata" ? [] : [metadataUrl],
          failure.name,
        );
      }

      let resolveCalls = 0;
      const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
      const unsafeResult = await verifyIssuerSignature({
        token,
        resolveHost: () => {
          resolveCalls += 1;
          return kind === "metadata" || resolveCalls === 2
            ? Promise.resolve([{ address: "127.0.0.1", family: 4 }])
            : publicResolveHost();
        },
        fetch: network.fetch,
      });

      assertDocumentError(
        unsafeResult,
        kind,
        "invalid",
        /globally reachable addresses/,
      );
      assert.deepEqual(network.calls, kind === "metadata" ? [] : [metadataUrl]);
    }
  });

  void it("rejects malformed, empty, excessive, and mixed resolver results", async () => {
    const { token } = await createDnsVerifiedFixture();
    const invalidResults: unknown[] = [
      [],
      null,
      "8.8.8.8",
      [{ address: "not-an-address", family: 4 }],
      [{ address: "8.8.8.8", family: 6 }],
      [
        { address: "8.8.8.8", family: 4 },
        { address: "127.0.0.1", family: 4 },
      ],
      Array.from({ length: 21 }, (_, index) => ({
        address: `8.8.8.${String(index)}`,
        family: 4,
      })),
    ];

    for (const addresses of invalidResults) {
      let fetchCalls = 0;
      const result = await verifyIssuerSignature({
        token,
        resolveHost: () => Promise.resolve(addresses),
        fetch: () => {
          fetchCalls += 1;
          return Promise.resolve(jsonResponse(metadata()));
        },
      });
      assertIssuerError(result, "METADATA_INVALID");
      assert.equal(fetchCalls, 0);
    }
  });

  void it("prefers caller cancellation triggered while validating resolver output", async () => {
    const { token } = await createDnsVerifiedFixture();
    const controller = new AbortController();
    let fetchCalls = 0;
    const hostileAddresses = new Proxy<unknown[]>([], {
      get(target, property, receiver): unknown {
        if (property === "length") {
          controller.abort("DO_NOT_EXPOSE");
          throw new Error("resolver output unavailable");
        }
        const value: unknown = Reflect.get(target, property, receiver);
        return value;
      },
    });

    const result = await verifyIssuerSignature({
      token,
      signal: controller.signal,
      resolveHost: () => Promise.resolve(hostileAddresses),
      fetch: () => {
        fetchCalls += 1;
        return Promise.resolve(jsonResponse(metadata()));
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "metadata target hostname resolution was aborted by the caller.",
    );
    assert.equal(fetchCalls, 0);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  void it("leaves default lookup limits and malformed-output classification to the request boundary", async () => {
    const { token } = await createDnsVerifiedFixture();
    const excessive = Array.from({ length: 21 }, () => ({
      address: "8.8.8.8",
      family: 4,
    }));

    for (const lookupOutput of [
      normalizeDefaultLookupAddresses(excessive),
      normalizeDefaultLookupAddresses([{ address: "8.8.8.8", family: "IPv4" }]),
    ]) {
      let fetchCalls = 0;
      const result = await verifyIssuerSignature({
        token,
        resolveHost: () => Promise.resolve(lookupOutput),
        fetch: () => {
          fetchCalls += 1;
          return Promise.resolve(jsonResponse(metadata()));
        },
      });

      assertIssuerError(result, "METADATA_INVALID");
      assert.equal(fetchCalls, 0);
    }
  });

  void it("rejects non-global IPv4 and IPv6 resolver addresses", async () => {
    const { token } = await createDnsVerifiedFixture();
    const unsafeAddresses = [
      "0.0.0.0",
      "10.0.0.1",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.1.1",
      "172.16.0.1",
      "192.0.0.1",
      "192.0.2.1",
      "192.88.99.1",
      "192.168.0.1",
      "198.18.0.1",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "::ffff:127.0.0.1",
      "::ffff:192.0.2.1",
      "64:ff9b::a00:1",
      "100::1",
      "2001::1",
      "2001:2::1",
      "2001:db8::1",
      "2002::1",
      "3fff::1",
      "5f00::1",
      "fc00::1",
      "fe80::1",
      "fec0::1",
      "ff00::1",
    ];

    for (const address of unsafeAddresses) {
      let fetchCalls = 0;
      const result = await verifyIssuerSignature({
        token,
        resolveHost: () =>
          Promise.resolve([{ address, family: address.includes(":") ? 6 : 4 }]),
        fetch: () => {
          fetchCalls += 1;
          return Promise.resolve(jsonResponse(metadata()));
        },
      });
      assertIssuerError(result, "METADATA_INVALID");
      assert.equal(fetchCalls, 0);
    }
  });

  void it("accepts public IPv4, IPv6, mapped IPv4, and duplicate answers", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const publicAddressSets = [
      [{ address: "8.8.8.8", family: 4 }],
      [{ address: "192.0.0.9", family: 4 }],
      [{ address: "192.0.0.10", family: 4 }],
      [{ address: "2606:4700:4700::1111", family: 6 }],
      [{ address: "::ffff:8.8.8.8", family: 6 }],
      [
        { address: "8.8.8.8", family: 4 },
        { address: "8.8.8.8", family: 4 },
      ],
    ];

    for (const addresses of publicAddressSets) {
      const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
      const result = await verifyIssuerSignature({
        token,
        resolveHost: () => Promise.resolve(addresses),
        fetch: network.fetch,
      });
      assert.equal(result.ok, true);
    }
  });

  void it("rejects a non-global JWKS resolution after metadata Fetch", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    let resolutions = 0;
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));

    const result = await verifyIssuerSignature({
      token,
      resolveHost: () => {
        resolutions += 1;
        return Promise.resolve([
          resolutions === 1
            ? { address: "8.8.8.8", family: 4 }
            : { address: "10.0.0.1", family: 4 },
        ]);
      },
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_INVALID");
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("defaults an absent algorithm list to EdDSA", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture({
      [metadataUrl]: () =>
        jsonResponse(metadata({ signing_alg_values_supported: undefined })),
      [jwksUrl]: () => jsonResponse({ keys: [fixture.issuerPublicJwk] }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
    assert.deepEqual(result.value.metadata.signing_alg_values_supported, [
      "EdDSA",
    ]);
  });

  for (const evtAlgorithm of issuerAlgorithms) {
    void it(`verifies an issuer signature using ${evtAlgorithm}`, async () => {
      const { fixture, token } = await createDnsVerifiedFixture({
        evtAlgorithm,
      });
      const network = createFetchFixture({
        [metadataUrl]: () =>
          jsonResponse(
            metadata({ signing_alg_values_supported: [evtAlgorithm] }),
          ),
        [jwksUrl]: () => jsonResponse({ keys: [fixture.issuerPublicJwk] }),
      });

      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assert.equal(result.ok, true);
    });
  }

  void it("contains metadata fetch rejections and malformed responses", async () => {
    const { token } = await createDnsVerifiedFixture();
    const failures: unknown[] = [
      new Error("offline"),
      "network rejected",
      { code: "ECONNRESET" },
    ];

    for (const failure of failures) {
      const result = await verifyIssuerSignature({
        token,
        fetch: () => rejectWith(failure),
      });
      assertIssuerError(result, "METADATA_FETCH_FAILED");
    }

    for (const response of [undefined, null, "response", {}]) {
      const result = await verifyIssuerSignature({
        token,
        fetch: () => Promise.resolve(response),
      });
      assertIssuerError(result, "METADATA_FETCH_FAILED");
    }
  });

  void it("rejects a non-success metadata status without requesting JWKS", async () => {
    const { token } = await createDnsVerifiedFixture();
    const network = createFetchFixture({
      [metadataUrl]: () => new Response("DO_NOT_LEAK", { status: 503 }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "METADATA_FETCH_FAILED");
    assert.deepEqual(network.calls, [metadataUrl]);
    if (!result.ok) {
      assert.equal(JSON.stringify(result.error).includes("DO_NOT_LEAK"), false);
    }
  });

  void it("turns metadata JSON failures into body-safe errors", async () => {
    const { token } = await createDnsVerifiedFixture();
    const body = "DO_NOT_LEAK_METADATA_BODY";

    for (const response of [
      new Response(body),
      {
        ok: true,
        status: 200,
        url: "",
        redirected: false,
        json: () => Promise.reject(new Error(body)),
      },
    ]) {
      const result = await verifyIssuerSignature({
        token,
        fetch: () => Promise.resolve(response),
      });
      assertIssuerError(result, "METADATA_INVALID");
      if (!result.ok) {
        assert.equal(JSON.stringify(result.error).includes(body), false);
      }
    }
  });

  void it("rejects malformed metadata", async () => {
    const { token } = await createDnsVerifiedFixture();
    const invalidMetadata: unknown[] = [
      null,
      [],
      "metadata",
      {},
      { issuance_endpoint: "https://accounts.example.com/issue" },
      { jwks_uri: jwksUrl },
      metadata({ issuance_endpoint: "not a URL" }),
      metadata({ jwks_uri: "not a URL" }),
      metadata({ signing_alg_values_supported: [] }),
      metadata({ signing_alg_values_supported: ["none"] }),
    ];

    for (const value of invalidMetadata) {
      const network = createFetchFixture({
        [metadataUrl]: () => jsonResponse(value),
      });
      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });
      assertIssuerError(result, "METADATA_INVALID");
      assert.deepEqual(network.calls, [metadataUrl]);
    }
  });

  for (const issuer of [
    undefined,
    null,
    "https://imposter.example.com",
    "http://accounts.example.com",
    "https://ACCOUNTS.example.com",
    "https://accounts.example.com/",
    "https://accounts.example.com:443",
    " https://accounts.example.com",
    "https://accounts.example.com\n",
  ]) {
    void it(`rejects metadata issuer ${JSON.stringify(issuer)} before fetching JWKS`, async () => {
      const { token } = await createDnsVerifiedFixture();
      const network = createFetchFixture({
        [metadataUrl]: () => jsonResponse(metadata({ issuer })),
      });

      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assertDocumentError(
        result,
        "metadata",
        "invalid",
        typeof issuer === "string"
          ? /does not match the delegated issuer/
          : /does not match the required schema/,
      );
      assert.deepEqual(network.calls, [metadataUrl]);
    });
  }

  void it("identifies schema-invalid metadata and JWKS documents", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();

    for (const kind of ["metadata", "JWKS"] as const) {
      const network = createFetchFixture(
        documentRoutes(
          kind,
          fixture.issuerPublicJwk,
          jsonResponse(kind === "metadata" ? {} : { keys: [] }),
        ),
      );

      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assertDocumentError(
        result,
        kind,
        "invalid",
        /does not match the required schema/,
      );
      assert.deepEqual(
        network.calls,
        kind === "metadata" ? [metadataUrl] : [metadataUrl, jwksUrl],
      );
    }
  });

  void it("requires safe HTTPS metadata endpoints", async () => {
    const { token } = await createDnsVerifiedFixture();
    const invalidEndpoints = [
      "http://accounts.example.com/endpoint",
      "https://user@accounts.example.com/endpoint",
      "https://:password@accounts.example.com/endpoint",
      "https://accounts.example.com:8443/endpoint",
      "https://localhost/endpoint",
    ];

    for (const endpoint of invalidEndpoints) {
      for (const property of ["issuance_endpoint", "jwks_uri"]) {
        const network = createFetchFixture({
          [metadataUrl]: () => jsonResponse(metadata({ [property]: endpoint })),
        });
        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });
        assertIssuerError(result, "METADATA_INVALID");
        assert.deepEqual(network.calls, [metadataUrl]);
      }
    }
  });

  void it("accepts issuer subdomain metadata endpoints", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
  });

  void it("accepts safe cross-origin metadata endpoints", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const crossOriginIssuanceUrl =
      "https://issuance.example.net/email-verification/issue";
    const crossOriginJwksUrl =
      "https://verifiable-credentials.example.net/email-verification/jwks";
    const network = createFetchFixture({
      [metadataUrl]: () =>
        jsonResponse(
          metadata({
            issuance_endpoint: crossOriginIssuanceUrl,
            jwks_uri: crossOriginJwksUrl,
          }),
        ),
      [crossOriginJwksUrl]: () =>
        jsonResponse({ keys: [fixture.issuerPublicJwk] }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
    assert.deepEqual(network.calls, [metadataUrl, crossOriginJwksUrl]);
  });

  void it("accepts empty, exact, and explicit default-port response URLs", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();

    for (const kind of ["metadata", "JWKS"] as const) {
      const target = new URL(documentUrl(kind));
      const explicitDefaultPort = `https://${target.hostname}:443${target.pathname}`;
      for (const responseUrl of ["", target.href, explicitDefaultPort]) {
        const response = {
          ok: true,
          status: 200,
          url: responseUrl,
          redirected: false,
          json: () => documentValue(kind, fixture.issuerPublicJwk),
        };
        const network = createFetchFixture(
          documentRoutes(kind, fixture.issuerPublicJwk, response),
        );

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assert.equal(result.ok, true, `${kind}: ${responseUrl}`);
      }
    }
  });

  void it("rejects every response URL component mismatch before reading JSON", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();

    for (const kind of ["metadata", "JWKS"] as const) {
      const target = new URL(documentUrl(kind));
      const wrongUrls = [
        "not a URL",
        "https://[",
        `http://${target.host}${target.pathname}`,
        `https://attacker.test${target.pathname}`,
        `https://${target.host}${target.pathname}/different`,
        `https://${target.host}${target.pathname}?different=true`,
        `https://${target.host}${target.pathname}#different`,
        `https://user:password@${target.host}${target.pathname}`,
        `https://:password@${target.host}${target.pathname}`,
        `https://${target.hostname}:8443${target.pathname}`,
      ];

      for (const responseUrl of wrongUrls) {
        let jsonCalls = 0;
        const response = {
          ok: true,
          status: 200,
          url: responseUrl,
          redirected: false,
          json: () => {
            jsonCalls += 1;
            return documentValue(kind, fixture.issuerPublicJwk);
          },
        };
        const network = createFetchFixture(
          documentRoutes(kind, fixture.issuerPublicJwk, response),
        );

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assertDocumentError(result, kind, "invalid", /unsafe redirect URL/);
        assert.equal(jsonCalls, 0, `${kind}: ${responseUrl}`);
      }
    }
  });

  void it("applies hostname policy through reachable metadata and JWKS URLs", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const permittedJwksUrls = [
      "https://accounts.example.com/email-verification/jwks",
      "https://keys.accounts.example.com/email-verification/jwks",
      "https://accounts.example.com.attacker.test/email-verification/jwks",
      "https://keys.accounts.example.com./email-verification/jwks",
    ];

    for (const permittedJwksUrl of permittedJwksUrls) {
      const network = createFetchFixture({
        [metadataUrl]: () =>
          jsonResponse(metadata({ jwks_uri: permittedJwksUrl })),
        [permittedJwksUrl]: () =>
          jsonResponse({ keys: [fixture.issuerPublicJwk] }),
      });
      const resolvedHosts: string[] = [];

      const result = await verifyIssuerSignature({
        token,
        resolveHost: (hostname: string) => {
          resolvedHosts.push(hostname);
          return publicResolveHost();
        },
        fetch: network.fetch,
      });

      assert.equal(result.ok, true, permittedJwksUrl);
      assert.deepEqual(resolvedHosts, [
        "accounts.example.com",
        new URL(permittedJwksUrl).hostname,
      ]);
    }

    for (const forbiddenHost of ["8.8.8.8", "localhost"]) {
      for (const property of ["issuance_endpoint", "jwks_uri"]) {
        const network = createFetchFixture({
          [metadataUrl]: () =>
            jsonResponse(
              metadata({
                [property]: `https://${forbiddenHost}/email-verification`,
              }),
            ),
        });

        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });

        assertDocumentError(
          result,
          "metadata",
          "invalid",
          /endpoints must be permitted HTTPS URLs/,
        );
        assert.deepEqual(network.calls, [metadataUrl]);
      }
    }
  });

  void it("rejects an issuer-subdomain response because it is not the requested URL", async () => {
    const { token } = await createDnsVerifiedFixture();
    let jsonCalls = 0;
    const responseUrl =
      "https://sub.accounts.example.com/.well-known/email-verification";
    const response = {
      ok: true,
      status: 200,
      url: responseUrl,
      redirected: false,
      json: () => {
        jsonCalls += 1;
        return metadata();
      },
    };
    const network = createFetchFixture({ [metadataUrl]: response });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertDocumentError(result, "metadata", "invalid", /unsafe redirect URL/);
    assert.equal(jsonCalls, 0);
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("rejects unsafe metadata redirect response URLs", async () => {
    const { token } = await createDnsVerifiedFixture();
    const unsafeUrls = [
      "http://accounts.example.com/.well-known/email-verification",
      "https://attacker.test/.well-known/email-verification",
      "https://accounts.example.com.attacker.test/.well-known/email-verification",
      "https://user@accounts.example.com/.well-known/email-verification",
      "https://accounts.example.com:8443/.well-known/email-verification",
    ];

    for (const url of unsafeUrls) {
      const result = await verifyIssuerSignature({
        token,
        fetch: () => Promise.resolve(responseWithUrl(metadata(), url)),
      });
      assertIssuerError(result, "METADATA_INVALID");
    }
  });

  void it("rejects an EVT algorithm not advertised by metadata", async () => {
    const { token } = await createDnsVerifiedFixture();
    const network = createFetchFixture({
      [metadataUrl]: () =>
        jsonResponse(metadata({ signing_alg_values_supported: ["ES256"] })),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "ALGORITHM_UNSUPPORTED",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "The EVT signing algorithm is not advertised by the issuer.",
    );
    assert.deepEqual(network.calls, [metadataUrl]);
  });

  void it("contains JWKS fetch rejections and malformed responses", async () => {
    const { token } = await createDnsVerifiedFixture();

    for (const failure of [new Error("offline"), "rejected", { code: 1 }]) {
      const calls: string[] = [];
      const result = await verifyIssuerSignature({
        token,
        fetch: (input: unknown) => {
          if (typeof input !== "string") {
            assert.fail("Expected issuer verification to fetch string URLs.");
          }
          calls.push(input);
          return input === metadataUrl
            ? Promise.resolve(jsonResponse(metadata()))
            : rejectWith(failure);
        },
      });
      assertIssuerError(result, "JWKS_FETCH_FAILED");
      assert.deepEqual(calls, [metadataUrl, jwksUrl]);
    }

    const result = await verifyIssuerSignature({
      token,
      fetch: (input: unknown) => {
        if (input === metadataUrl)
          return Promise.resolve(jsonResponse(metadata()));
        return Promise.resolve({ unexpected: true });
      },
    });
    assertIssuerError(result, "JWKS_FETCH_FAILED");
  });

  void it("rejects a non-success JWKS status without parsing its body", async () => {
    const { token } = await createDnsVerifiedFixture();
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () => new Response("DO_NOT_LEAK", { status: 404 }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_FETCH_FAILED");
    if (!result.ok) {
      assert.equal(JSON.stringify(result.error).includes("DO_NOT_LEAK"), false);
    }
  });

  void it("turns JWKS JSON failures into body-safe errors", async () => {
    const { token } = await createDnsVerifiedFixture();
    const body = "DO_NOT_LEAK_JWKS_BODY";
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () => new Response(body),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_INVALID");
    if (!result.ok) {
      assert.equal(JSON.stringify(result.error).includes(body), false);
    }
  });

  void it("rejects invalid and unbounded JWKS documents", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const privateKey = { ...fixture.issuerPublicJwk, d: "private" };
    const invalidJwks: unknown[] = [
      null,
      [],
      {},
      { keys: [] },
      { keys: Array.from({ length: 21 }, () => fixture.issuerPublicJwk) },
      { keys: [privateKey] },
    ];

    for (const jwks of invalidJwks) {
      const network = createFetchFixture({
        [metadataUrl]: () => jsonResponse(metadata()),
        [jwksUrl]: () => jsonResponse(jwks),
      });
      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });
      assertIssuerError(result, "JWKS_INVALID");
    }
  });

  void it("rejects unsafe JWKS redirect response URLs", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const response = responseWithUrl(
      { keys: [fixture.issuerPublicJwk] },
      "https://keys.accounts.example.com.attacker.test/jwks",
    );
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: response,
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_INVALID");
  });

  void it("rejects a different key id and an incompatible key", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const incompatibleKeys: PublicJwk[] = [
      { ...fixture.issuerPublicJwk, kid: "another-key" },
      { ...fixture.issuerPublicJwk, alg: "ES256" },
    ];

    for (const key of incompatibleKeys) {
      const network = createFetchFixture({
        [metadataUrl]: () => jsonResponse(metadata()),
        [jwksUrl]: () => jsonResponse({ keys: [key] }),
      });
      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });
      assertVerificationError(result, {
        stage: "issuer",
        code: "EVT_SIGNATURE_INVALID",
        cause: "absent",
      });
      assert.equal(
        result.error.message,
        "No issuer key matches the EVT protected header.",
      );
    }
  });

  void it("accepts missing and matching optional issuer verification policy", async () => {
    for (const policy of [
      { alg: undefined, use: undefined, key_ops: undefined },
      { alg: "EdDSA", use: "sig", key_ops: ["verify"] },
      {
        alg: "EdDSA",
        use: "sig",
        key_ops: ["verify"],
        e: "AQAB",
        n: "AQ",
      },
    ] satisfies readonly Record<string, unknown>[]) {
      const { fixture, token } = await createDnsVerifiedFixture();
      const network = createFetchFixture({
        [metadataUrl]: () => jsonResponse(metadata()),
        [jwksUrl]: () =>
          jsonResponse({
            keys: [{ ...fixture.issuerPublicJwk, ...policy }],
          }),
      });

      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assert.equal(result.ok, true);
    }
  });

  void it("rejects mismatched optional issuer verification policy", async () => {
    for (const policy of [
      { alg: "ES256" },
      { use: "enc" },
      { key_ops: ["sign"] },
    ] satisfies readonly Record<string, unknown>[]) {
      const { fixture, token } = await createDnsVerifiedFixture();
      const network = createFetchFixture({
        [metadataUrl]: () => jsonResponse(metadata()),
        [jwksUrl]: () =>
          jsonResponse({
            keys: [{ ...fixture.issuerPublicJwk, ...policy }],
          }),
      });

      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assertVerificationError(result, {
        stage: "issuer",
        code: "EVT_SIGNATURE_INVALID",
        cause: "absent",
      });
      assert.equal(
        result.error.message,
        "No issuer key matches the EVT protected header.",
      );
    }
  });

  void it("tries bounded matching keys until one verifies", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const wrongKeys: PublicJwk[] = [];
    for (let index = 0; index < 9; index += 1) {
      const pair = await generateKeyPair("Ed25519", { extractable: true });
      const jwk = await exportJWK(pair.publicKey);
      wrongKeys.push(
        PublicJwkSchema.parse({
          ...jwk,
          alg: "EdDSA",
          kid: "issuer-key",
        }),
      );
    }
    const irrelevantKeys = Array.from({ length: 10 }, (_, index) => ({
      kty: "RSA" as const,
      kid: `irrelevant-key-${String(index)}`,
      e: "AQAB",
      n: "AQ",
    }));
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: [...irrelevantKeys, ...wrongKeys, fixture.issuerPublicJwk],
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
  });

  void it("verifies an EVT without kid against a compatible identified key", async () => {
    const { fixture, token } = await createDnsVerifiedFixture({
      includeEvtKid: false,
    });
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () => jsonResponse({ keys: [fixture.issuerPublicJwk] }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
  });

  void it("tries compatible keys with different key ids when the EVT has no kid", async () => {
    const { fixture, token } = await createDnsVerifiedFixture({
      includeEvtKid: false,
    });
    const wrongKeys: PublicJwk[] = [];
    for (let index = 0; index < 4; index += 1) {
      const pair = await generateKeyPair("Ed25519", { extractable: true });
      wrongKeys.push(
        PublicJwkSchema.parse({
          ...(await exportJWK(pair.publicKey)),
          alg: "EdDSA",
          kid: `wrong-key-${String(index)}`,
        }),
      );
    }
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: [
            ...wrongKeys,
            { ...fixture.issuerPublicJwk, kid: "valid-different-key-id" },
          ],
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
  });

  void it("refuses more than ten compatible keys when the EVT has no kid", async () => {
    const { fixture, token } = await createDnsVerifiedFixture({
      includeEvtKid: false,
    });
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: Array.from({ length: 11 }, (_, index) => ({
            ...fixture.issuerPublicJwk,
            kid: `key-${String(index)}`,
          })),
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_INVALID");
  });

  void it("does not count incompatible keys when the EVT has no kid", async () => {
    const { fixture, token } = await createDnsVerifiedFixture({
      includeEvtKid: false,
    });
    const incompatibleKey = {
      kty: "RSA",
      e: "AQAB",
      n: "AQ",
    };
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: [
            fixture.issuerPublicJwk,
            ...Array.from({ length: 10 }, () => incompatibleKey),
          ],
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
  });

  void it("rejects ambiguous matching keys when none verifies", async () => {
    const { token } = await createDnsVerifiedFixture();
    const wrongKeys: PublicJwk[] = [];
    for (let index = 0; index < 2; index += 1) {
      const pair = await generateKeyPair("Ed25519", { extractable: true });
      const jwk = await exportJWK(pair.publicKey);
      wrongKeys.push(
        PublicJwkSchema.parse({
          ...jwk,
          alg: "EdDSA",
          kid: "issuer-key",
        }),
      );
    }
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () => jsonResponse({ keys: wrongKeys }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "EVT_SIGNATURE_INVALID",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "No matching issuer key verified the EVT signature.",
    );
  });

  void it("refuses to try more than ten matching keys", async () => {
    const { token } = await createDnsVerifiedFixture();
    const wrongKeys: PublicJwk[] = [];
    for (let index = 0; index < 11; index += 1) {
      const pair = await generateKeyPair("Ed25519", { extractable: true });
      const jwk = await exportJWK(pair.publicKey);
      wrongKeys.push(
        PublicJwkSchema.parse({
          ...jwk,
          alg: "EdDSA",
          kid: "issuer-key",
        }),
      );
    }
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () => jsonResponse({ keys: wrongKeys }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "JWKS_INVALID",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "More than 10 issuer keys matched the EVT header.",
    );
  });

  void it("rejects eleven duplicate matching keys before verification", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: Array.from({ length: 11 }, () => fixture.issuerPublicJwk),
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_INVALID");
  });

  void it("counts malformed matching keys before JOSE can skip imports", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const malformedKey = { ...fixture.issuerPublicJwk, x: "AA" };
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: [
            fixture.issuerPublicJwk,
            ...Array.from({ length: 10 }, () => malformedKey),
          ],
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertIssuerError(result, "JWKS_INVALID");
  });

  void it("does not count same-kid keys incompatible with the EVT algorithm", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const incompatibleKey = {
      kty: "RSA",
      kid: "issuer-key",
      e: "AQAB",
      n: "AQ",
    };
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({
          keys: [
            fixture.issuerPublicJwk,
            ...Array.from({ length: 10 }, () => incompatibleKey),
          ],
        }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assert.equal(result.ok, true);
  });

  void it("imports every matching key before trying a valid signature", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const malformedKey = { ...fixture.issuerPublicJwk, x: "AA" };
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        jsonResponse({ keys: [fixture.issuerPublicJwk, malformedKey] }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "JWKS_INVALID",
      cause: "present",
    });
    assert.equal(
      result.error.message,
      "A matching issuer JWK contains invalid cryptographic key material.",
    );
  });

  void it("separates a non-signature JOSE failure from signature mismatch", async () => {
    const { token } = await createDnsVerifiedFixture({
      evtAlgorithm: "RS256",
    });
    const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 1_024 });
    const undersizedKey = PublicJwkSchema.parse({
      ...publicKey.export({ format: "jwk" }),
      alg: "RS256",
      kid: "issuer-key",
    });
    const network = createFetchFixture({
      [metadataUrl]: () =>
        jsonResponse(metadata({ signing_alg_values_supported: ["RS256"] })),
      [jwksUrl]: () => jsonResponse({ keys: [undersizedKey] }),
    });

    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "JWKS_INVALID",
      cause: "present",
    });
    assert.equal(
      result.error.message,
      "A matching issuer key could not be used safely.",
    );
    const cause = result.error.cause;
    if (cause === undefined) assert.fail("Expected a JOSE failure cause.");
    assert.match(cause, /modulusLength.*2048 bits or larger/);
  });

  void it("rejects tampered EVT payloads and signatures", async () => {
    const fixture = await createTokenFixture();
    const tamperedPayload = Buffer.from(
      JSON.stringify({
        iss: fixture.issuer,
        iat: fixture.evtIssuedAt,
        cnf: { jwk: fixture.holderPublicJwk },
        email: fixture.email,
        email_verified: true,
        tampered: true,
      }),
    ).toString("base64url");
    const tamperedEvts = [
      mutateCompactPart(fixture.evt, 1, () => tamperedPayload),
      mutateCompactPart(
        fixture.evt,
        2,
        (value) => `${value.startsWith("A") ? "B" : "A"}${value.slice(1)}`,
      ),
    ];

    for (const evt of tamperedEvts) {
      const rebuilt = await fixture.rebuildToken({ evtCompact: evt });
      const token = await createDnsVerifiedToken(rebuilt.token, fixture);
      const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });
      assertIssuerError(result, "EVT_SIGNATURE_INVALID");
    }
  });

  void it("rejects tampered EVT kid and algorithm headers", async () => {
    const fixture = await createTokenFixture();
    const encodeHeader = (value: Record<string, unknown>) =>
      Buffer.from(JSON.stringify(value)).toString("base64url");
    const cases: {
      header: Record<string, unknown>;
      code: VerificationErrorCode;
    }[] = [
      {
        header: { alg: "EdDSA", kid: "unknown-key", typ: "evt+jwt" },
        code: "EVT_SIGNATURE_INVALID",
      },
      {
        header: { alg: "ES256", kid: "issuer-key", typ: "evt+jwt" },
        code: "ALGORITHM_UNSUPPORTED",
      },
    ];

    for (const testCase of cases) {
      const evt = mutateCompactPart(fixture.evt, 0, () =>
        encodeHeader(testCase.header),
      );
      const rebuilt = await fixture.rebuildToken({ evtCompact: evt });
      const token = await createDnsVerifiedToken(rebuilt.token, fixture);
      const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });
      assertIssuerError(result, testCase.code);
    }
  });

  void it("accepts a freshly re-signed EVT and rebuilt key binding", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      evtPayload: {
        iss: fixture.issuer,
        iat: fixture.evtIssuedAt,
        cnf: { jwk: fixture.holderPublicJwk },
        email: fixture.email,
        email_verified: true,
        example_claim: "preserved",
      },
    });
    const token = await createDnsVerifiedToken(rebuilt.token, fixture);
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));

    const result = await verifyIssuerSignature({ token, fetch: network.fetch });

    assert.equal(result.ok, true);
    assert.equal(
      result.value.token.token.token.token.evt.claims["example_claim"],
      "preserved",
    );
  });

  void it("contains a throwing token getter on the public issuer input", async () => {
    const result = await verifyIssuerSignatureImplementation({
      get token(): never {
        throw new Error("input unavailable");
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "INVALID_INPUT",
      cause: "present",
    });
    assert.match(result.error.message, /input could not be read safely/);
  });

  for (const kind of ["metadata", "JWKS"] as const) {
    void it(`contains unreadable ${kind} fields without exposing their errors`, async () => {
      const { fixture, token } = await createDnsVerifiedFixture();
      const document = Object.defineProperty(
        documentValue(kind, fixture.issuerPublicJwk),
        kind === "metadata" ? "issuer" : "keys",
        {
          get(): never {
            throw new Error("DO_NOT_EXPOSE");
          },
        },
      );
      const response = {
        ok: true,
        status: 200,
        url: "",
        redirected: false,
        json: () => Promise.resolve(document),
      };
      const network = createFetchFixture(
        documentRoutes(kind, fixture.issuerPublicJwk, response),
      );
      const result = await verifyIssuerSignature({
        token,
        fetch: network.fetch,
      });

      assertDocumentError(result, kind, "invalid", /could not be read safely/);
      assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
      assert.deepEqual(
        network.calls,
        kind === "metadata" ? [metadataUrl] : [metadataUrl, jwksUrl],
      );
    });
  }

  void it("rejects caller-supplied parsed claims that differ from the compact EVT", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    const fabricatedToken = structuredClone(token);
    fabricatedToken.token.token.token.evt.claims.email = "attacker@example.com";
    let resolveCalls = 0;

    const result = await verifyIssuerSignature({
      token: fabricatedToken,
      fetch: network.fetch,
      resolveHost: () => {
        resolveCalls += 1;
        return publicResolveHost();
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "INVALID_INPUT",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "The DNS-verified token does not preserve key-binding preflight.",
    );
    assert.equal(resolveCalls, 0);
    assert.deepEqual(network.calls, []);
  });

  void it("rejects a caller-supplied holder key that differs from the compact EVT", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const unrelatedFixture = await createTokenFixture();
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    const fabricatedClaims = {
      ...token.token.token.token.evt.claims,
      cnf: { jwk: unrelatedFixture.holderPublicJwk },
    };
    const fabricatedToken = structuredClone(token);
    fabricatedToken.token.token.token.evt.rawClaims = fabricatedClaims;
    fabricatedToken.token.token.token.evt.claims = fabricatedClaims;

    const result = await verifyIssuerSignature({
      token: fabricatedToken,
      fetch: network.fetch,
    });

    assertIssuerError(result, "INVALID_INPUT");
    assert.deepEqual(network.calls, []);
  });

  void it("contains hostile nested extensions during key-binding preflight revalidation", async () => {
    const { fixture, token } = await createExtensionFixture();
    const hostileExtension = new Proxy(
      { value: "signed" },
      {
        getOwnPropertyDescriptor() {
          throw new Error("extension unavailable");
        },
      },
    );
    const hostileToken = structuredClone(token);
    hostileToken.token.token.token.evt.rawClaims["example_extension"] =
      hostileExtension;
    hostileToken.token.token.token.evt.claims["example_extension"] =
      hostileExtension;
    const parsedHostileToken = DnsVerifiedTokenSchema.safeParse(hostileToken);
    assert.equal(parsedHostileToken.success, true);
    assert.equal(
      parsedHostileToken.data.token.token.token.evt.rawClaims[
        "example_extension"
      ],
      hostileExtension,
    );
    assert.equal(
      parsedHostileToken.data.token.token.token.evt.claims["example_extension"],
      hostileExtension,
    );
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    let resolveCalls = 0;

    const result = await verifyIssuerSignature({
      token: parsedHostileToken.data,
      fetch: network.fetch,
      resolveHost: () => {
        resolveCalls += 1;
        return publicResolveHost();
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "INVALID_INPUT",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "The DNS-verified token does not preserve key-binding preflight.",
    );
    assert.equal(
      JSON.stringify(result).includes("extension unavailable"),
      false,
    );
    assert.equal(resolveCalls, 0);
    assert.deepEqual(network.calls, []);
  });

  void it("contains an extension that becomes unreadable after preflight", async () => {
    const { fixture, token } = await createExtensionFixture();
    // Keep the extension readable for the entire synchronous preflight
    // comparison, then revoke it before the issuer stage compares it again.
    const extension = Proxy.revocable(
      { value: "signed" },
      {
        ownKeys(target) {
          queueMicrotask(extension.revoke);
          return Reflect.ownKeys(target);
        },
      },
    );
    token.token.token.token.evt.rawClaims["example_extension"] =
      extension.proxy;
    token.token.token.token.evt.claims["example_extension"] = extension.proxy;
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));

    const result = await verifyIssuerSignature({ token, fetch: network.fetch });

    assertVerificationError(result, {
      stage: "issuer",
      code: "INVALID_INPUT",
      cause: "present",
    });
    assert.match(
      result.error.message,
      /preflight invariants could not be compared safely/,
    );
    assert.deepEqual(network.calls, []);
  });

  void it("rejects a preflight-stage value that revalidation reconstructs differently", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const wrongPreflightIssuer = structuredClone(token);
    wrongPreflightIssuer.token.issuer = "attacker.example.com";
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    let resolveCalls = 0;

    const result = await verifyIssuerSignature({
      token: wrongPreflightIssuer,
      fetch: network.fetch,
      resolveHost: () => {
        resolveCalls += 1;
        return publicResolveHost();
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "INVALID_INPUT",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "The DNS-verified token is inconsistent with key-binding preflight.",
    );
    assert.equal(resolveCalls, 0);
    assert.deepEqual(network.calls, []);
  });

  void it("rejects an outer DNS issuer that differs from the revalidated issuer", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const wrongDnsIssuer = structuredClone(token);
    wrongDnsIssuer.issuer = "attacker.example.com";
    const network = createFetchFixture(validRoutes(fixture.issuerPublicJwk));
    let resolveCalls = 0;

    const result = await verifyIssuerSignature({
      token: wrongDnsIssuer,
      fetch: network.fetch,
      resolveHost: () => {
        resolveCalls += 1;
        return publicResolveHost();
      },
    });

    assertVerificationError(result, {
      stage: "issuer",
      code: "INVALID_INPUT",
      cause: "absent",
    });
    assert.equal(
      result.error.message,
      "The DNS-verified token is inconsistent with key-binding preflight.",
    );
    assert.equal(resolveCalls, 0);
    assert.deepEqual(network.calls, []);
  });

  void it("rejects raw ASCII whitespace and controls in metadata URLs", async () => {
    const { token } = await createDnsVerifiedFixture();
    const unsafeUrls = [
      "https://accounts.exam\tple.com/endpoint",
      "https://accounts.exam\nple.com/endpoint",
      "https://accounts.exam\rple.com/endpoint",
    ];

    for (const url of unsafeUrls) {
      for (const property of ["issuance_endpoint", "jwks_uri"]) {
        const network = createFetchFixture({
          [metadataUrl]: () => jsonResponse(metadata({ [property]: url })),
        });
        const result = await verifyIssuerSignature({
          token,
          fetch: network.fetch,
        });
        assertIssuerError(result, "METADATA_INVALID");
        assert.deepEqual(network.calls, [metadataUrl]);
      }
    }
  });

  void it("rejects raw ASCII whitespace and controls in response URLs", async () => {
    const { fixture, token } = await createDnsVerifiedFixture();
    const unsafeMetadataResponseUrls = [
      "https://accounts.exam\tple.com/.well-known/email-verification",
      "https://accounts.exam\nple.com/.well-known/email-verification",
      "https://accounts.exam\rple.com/.well-known/email-verification",
    ];

    for (const responseUrl of unsafeMetadataResponseUrls) {
      const result = await verifyIssuerSignature({
        token,
        fetch: (input: unknown) =>
          Promise.resolve(
            input === metadataUrl
              ? responseWithUrl(metadata(), responseUrl)
              : jsonResponse({ keys: [fixture.issuerPublicJwk] }),
          ),
      });
      assertIssuerError(result, "METADATA_INVALID");
    }

    const unsafeJwksResponseUrl =
      "https://keys.accounts.exam\tple.com/email-verification/jwks";
    const network = createFetchFixture({
      [metadataUrl]: () => jsonResponse(metadata()),
      [jwksUrl]: () =>
        responseWithUrl(
          { keys: [fixture.issuerPublicJwk] },
          unsafeJwksResponseUrl,
        ),
    });
    const result = await verifyIssuerSignature({
      token,
      fetch: network.fetch,
    });
    assertIssuerError(result, "JWKS_INVALID");
  });

  void it("rejects a fabricated non-canonical issuer before Fetch", async () => {
    const { token } = await createDnsVerifiedFixture();
    const calls: string[] = [];

    const result = await verifyIssuerSignature({
      token: { ...token, issuer: "accounts.example.com@attacker.test" },
      fetch: (input: unknown) => {
        calls.push(String(input));
        return Promise.resolve(jsonResponse(metadata()));
      },
    });

    assertIssuerError(result, "INVALID_INPUT");
    assert.deepEqual(calls, []);
  });
});

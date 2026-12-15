import assert from "node:assert/strict";
import { resolveTxt as defaultResolveTxt } from "node:dns/promises";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { generateKeyPair } from "jose";
import { parseToken } from "../src/parse-token.js";
import type {
  Result,
  VerificationErrorCode,
  VerificationStage,
} from "../src/result.js";
import {
  VerifyEmailTokenInputSchema,
  type VerifiedEmail,
} from "../src/schemas.js";
import { verifyEmailToken } from "../src/verify-token.js";
import { assertVerificationError } from "./helpers/assert-result.js";
import {
  boundedDeferred,
  withinFixtureWatchdogs,
  withinWatchdog,
} from "./helpers/bounded-deferred.js";
import { createFetchFixture } from "./helpers/network-fixture.js";
import { createTokenFixture } from "./helpers/token-fixture.js";

const nowEpochSeconds = 1_800_000_000;
const metadataUrl =
  "https://accounts.example.com/.well-known/email-verification";
const jwksUrl = "https://keys.accounts.example.com/email-verification/jwks";
const normalizationAcceptedAsciiControls = ["\t", "\r", "\n"];

function publicResolveHost(): Promise<
  readonly { address: string; family: 4 | 6 }[]
> {
  return Promise.resolve([{ address: "8.8.8.8", family: 4 }]);
}

type TokenFixture = Awaited<ReturnType<typeof createTokenFixture>>;

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function metadata(overrides: Record<string, unknown> = {}) {
  return {
    issuer: "https://accounts.example.com",
    issuance_endpoint: "https://accounts.example.com/email-verification/issue",
    jwks_uri: jwksUrl,
    signing_alg_values_supported: ["EdDSA"],
    ...overrides,
  };
}

function validRoutes(fixture: TokenFixture) {
  return {
    [metadataUrl]: () => jsonResponse(metadata()),
    [jwksUrl]: () => jsonResponse({ keys: [fixture.issuerPublicJwk] }),
  };
}

function validInput(
  fixture: TokenFixture,
  overrides: Record<string, unknown> = {},
) {
  const network = createFetchFixture(validRoutes(fixture));
  const dnsCalls: string[] = [];
  const hostCalls: string[] = [];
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
      resolveHost: (hostname: string) => {
        hostCalls.push(hostname);
        return publicResolveHost();
      },
      fetch: network.fetch,
      ...overrides,
    },
    dnsCalls,
    hostCalls,
    fetchCalls: network.calls,
  };
}

function assertFailure(
  result: Result<VerifiedEmail>,
  stage: VerificationStage,
  code: VerificationErrorCode,
  cause: "present" | "absent" = "absent",
): void {
  assertVerificationError(
    result,
    {
      stage,
      code,
      cause,
    },
    `${stage}/${code}`,
  );
  const operation = {
    input: /input|verification/i,
    parse: /token|disclosure|KB-JWT/i,
    "expected-values":
      /expected-values|audience|email|nonce|token|clock|issued/i,
    "key-binding": /key-binding|signature|claimed EVT issuer|SD hash|sd_hash/i,
    dns: /TXT|DNS|issuer delegation/i,
    issuer: /metadata|JWKS|issuer|algorithm/i,
  }[stage];
  assert.ok(operation, `Missing operation fragment for ${stage}`);
  assert.match(result.error.message, operation);
}

function mutateSignature(compact: string): string {
  const parts = compact.split(".");
  const signature = parts[2];
  if (signature === undefined) assert.fail("Compact signature is missing.");
  const first = signature[0];
  if (first === undefined) assert.fail("Compact signature is empty.");
  parts[2] = `${first === "A" ? "B" : "A"}${signature.slice(1)}`;
  return parts.join(".");
}

void describe("verifyEmailToken", () => {
  void it("verifies generated claims and rejects a different nonce before network access", async () => {
    const label = fc
      .array(
        fc
          .integer({ min: 97, max: 122 })
          .map((code) => String.fromCharCode(code)),
        {
          minLength: 1,
          maxLength: 20,
        },
      )
      .map((characters) => characters.join(""));
    await fc.assert(
      fc.asyncProperty(
        label,
        label,
        fc.boolean(),
        fc.boolean(),
        async (localPart, nonce, discloseEmail, includeEvtKid) => {
          const fixture = await createTokenFixture({
            email: `${localPart}@example.com`,
            nonce,
            discloseEmail,
            includeEvtKid,
          });
          const { input, dnsCalls, fetchCalls } = validInput(fixture);
          const parsed = await parseToken(fixture.token);
          assert.equal(parsed.ok, true);
          const result = await withinWatchdog(verifyEmailToken(input), 1_000);
          assert.equal(result.ok, true);
          assert.deepEqual(result.value, {
            email: fixture.email,
            issuer: "accounts.example.com",
            audience: fixture.audience,
            issuedAt: {
              evt: fixture.evtIssuedAt,
              keyBinding: fixture.kbIssuedAt,
            },
            claims: parsed.value.evt.claims,
          });
          assert.deepEqual(dnsCalls, ["_email-verification.example.com"]);
          assert.deepEqual(fetchCalls, [metadataUrl, jwksUrl]);
          const replay = validInput(fixture, { nonce: `${nonce}-different` });
          const failure = await withinWatchdog(
            verifyEmailToken(replay.input),
            1_000,
          );
          assertFailure(failure, "expected-values", "NONCE_MISMATCH");
          assert.deepEqual(
            [replay.dnsCalls, replay.hostCalls, replay.fetchCalls],
            [[], [], []],
          );
        },
      ),
      {
        ...propertyParameters,
        numRuns: 100,
        examples: [
          ["user", "example-nonce", false, true],
          ["user", "example-nonce", false, false],
          ["user", "example-nonce", true, true],
          ["user", "example-nonce", true, false],
        ],
      },
    );
  });

  void it("calls DNS, metadata, and JWKS in protocol trust order", async () => {
    const fixture = await createTokenFixture();
    const events: string[] = [];
    const network = createFetchFixture(validRoutes(fixture));

    const result = await verifyEmailToken({
      token: fixture.token,
      nonce: fixture.nonce,
      email: fixture.email,
      audience: fixture.audience,
      now: () => nowEpochSeconds * 1_000,
      resolveTxt: (hostname) => {
        events.push(hostname);
        return Promise.resolve([["iss=accounts.example.com"]]);
      },
      resolveHost: (hostname) => {
        events.push(`resolve:${hostname}`);
        return publicResolveHost();
      },
      fetch: async (input) => {
        const url =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.href
              : input.url;
        events.push(url);
        return network.fetch(input);
      },
    });

    assert.equal(result.ok, true);
    assert.deepEqual(events, [
      "_email-verification.example.com",
      "resolve:accounts.example.com",
      metadataUrl,
      "resolve:keys.accounts.example.com",
      jwksUrl,
    ]);
  });

  void it("parses documented defaults without making network requests", () => {
    const parsed = VerifyEmailTokenInputSchema.parse({
      token: "not-run",
      nonce: "example-nonce",
      email: "user@example.com",
      audience: "https://rp.example.com",
    });

    assert.equal(parsed.maxTokenAgeSeconds, 300);
    assert.equal(parsed.clockToleranceSeconds, 60);
    assert.equal(parsed.fetch, globalThis.fetch);
    assert.equal(parsed.resolveTxt, defaultResolveTxt);
    assert.equal(typeof parsed.resolveHost, "function");
    assert.equal(typeof parsed.now, "function");
    assert.equal(parsed.signal, undefined);
    assert.equal(parsed.timeoutMs, null);
    assert.deepEqual(parsed.timeouts, {
      resolveTxtMs: null,
      resolveHostMs: null,
      metadataFetchMs: null,
      jwksFetchMs: null,
    });
  });

  void it("returns an aborted input result before dependencies run", async () => {
    const fixture = await createTokenFixture();
    const controller = new AbortController();
    controller.abort("DO_NOT_EXPOSE");
    const { input, dnsCalls, fetchCalls } = validInput(fixture, {
      signal: controller.signal,
    });

    const result = await verifyEmailToken(input);

    assertFailure(result, "input", "REQUEST_ABORTED");
    assert.deepEqual(dnsCalls, []);
    assert.deepEqual(fetchCalls, []);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  void it("applies the overall deadline when operation limits are null", async () => {
    const fixture = await createTokenFixture();
    let deferred: ReturnType<typeof boundedDeferred<string[][]>> | undefined;
    let markStarted!: () => void;
    const callbackStarted = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const { input, fetchCalls } = validInput(fixture, {
      timeoutMs: 100,
      timeouts: null,
      resolveTxt: () => {
        markStarted();
        deferred = boundedDeferred([["iss=accounts.example.com"]], 250);
        return deferred.promise;
      },
    });

    let result: Result<VerifiedEmail>;
    try {
      const pending = verifyEmailToken(input);
      result = await withinFixtureWatchdogs(callbackStarted, pending, 1_000);
    } finally {
      deferred?.cleanup();
    }

    assertFailure(result, "dns", "REQUEST_TIMEOUT");
    assert.deepEqual(fetchCalls, []);
    assert.equal(deferred?.fallbackReached(), false);
  });

  void it("applies every nested timeout to its named external operation", async () => {
    const fixture = await createTokenFixture();
    interface FixtureDeferred {
      cleanup(): void;
      fallbackReached(): boolean;
    }
    interface DeferredRegistry {
      create<T>(fallback: T): Promise<T>;
    }
    const cases: readonly [
      string,
      (
        markStarted: () => void,
        deferredRegistry: DeferredRegistry,
      ) => {
        overrides: Record<string, unknown>;
      },
      "dns" | "issuer",
      readonly string[],
    ][] = [
      [
        "resolveTxtMs",
        (markStarted, deferredRegistry) => {
          return {
            overrides: {
              resolveTxt: () => {
                markStarted();
                return deferredRegistry.create([["iss=accounts.example.com"]]);
              },
              timeouts: { resolveTxtMs: 1 },
            },
          };
        },
        "dns",
        [],
      ],
      [
        "resolveHostMs",
        (markStarted, deferredRegistry) => {
          return {
            overrides: {
              resolveHost: () => {
                markStarted();
                return deferredRegistry.create([
                  { address: "8.8.8.8", family: 4 },
                ] as const);
              },
              timeouts: { resolveHostMs: 1 },
            },
          };
        },
        "issuer",
        [],
      ],
      [
        "metadataFetchMs",
        (markStarted, deferredRegistry) => {
          return {
            overrides: {
              fetch: () => {
                markStarted();
                return deferredRegistry.create(jsonResponse(metadata()));
              },
              timeouts: { metadataFetchMs: 1 },
            },
          };
        },
        "issuer",
        [metadataUrl],
      ],
      [
        "jwksFetchMs",
        (markStarted, deferredRegistry) => {
          return {
            overrides: {
              fetch: (input: string | URL | Request) => {
                const url =
                  typeof input === "string"
                    ? input
                    : input instanceof URL
                      ? input.href
                      : input.url;
                if (url === metadataUrl)
                  return Promise.resolve(jsonResponse(metadata()));
                markStarted();
                return deferredRegistry.create(
                  jsonResponse({ keys: [fixture.issuerPublicJwk] }),
                );
              },
              timeouts: { jwksFetchMs: 1 },
            },
          };
        },
        "issuer",
        [metadataUrl, jwksUrl],
      ],
    ];

    for (const [name, makeFixture, stage, expectedFetchCalls] of cases) {
      const fetchCalls: string[] = [];
      let markStarted!: () => void;
      const callbackStarted = new Promise<void>((resolve) => {
        markStarted = resolve;
      });
      const deferreds: FixtureDeferred[] = [];
      const deferredRegistry: DeferredRegistry = {
        create<T>(fallback: T): Promise<T> {
          const deferred = boundedDeferred(fallback, 250);
          deferreds.push(deferred);
          return deferred.promise;
        },
      };
      const { overrides } = makeFixture(markStarted, deferredRegistry);
      const overrideFetch = overrides["fetch"];
      const typedFetch = overrideFetch as (
        request: string | URL | Request,
        init?: RequestInit,
      ) => Promise<Response>;
      const { input } = validInput(fixture, {
        ...overrides,
        ...(typeof overrideFetch === "function"
          ? {
              fetch: (request: string | URL | Request, init?: RequestInit) => {
                const url =
                  typeof request === "string"
                    ? request
                    : request instanceof URL
                      ? request.href
                      : request.url;
                fetchCalls.push(url);
                return typedFetch(request, init);
              },
            }
          : {}),
      });

      let result: Result<VerifiedEmail>;
      try {
        const pending = verifyEmailToken(input);
        result = await withinFixtureWatchdogs(callbackStarted, pending, 1_000);
      } finally {
        for (const deferred of deferreds) deferred.cleanup();
      }

      assertFailure(result, stage, "REQUEST_TIMEOUT");
      assert.deepEqual(fetchCalls, expectedFetchCalls, name);
      assert.equal(deferreds.length, 1, name);
      assert.equal(
        deferreds.every((deferred) => !deferred.fallbackReached()),
        true,
        name,
      );
    }
  });

  void it("leaves omitted timeout defaults unbounded", async () => {
    const fixture = await createTokenFixture();
    const { input } = validInput(fixture, {
      resolveTxt: async () => {
        await new Promise<void>((resolve) => setTimeout(resolve, 5));
        return [["iss=accounts.example.com"]];
      },
    });

    const result = await verifyEmailToken(input);

    assert.equal(result.ok, true);
  });

  void it("cancels during DNS and does not expose the abort reason or continue", async () => {
    const fixture = await createTokenFixture();
    const controller = new AbortController();
    let deferred: ReturnType<typeof boundedDeferred<string[][]>> | undefined;
    let markStarted!: () => void;
    const callbackStarted = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const { input, fetchCalls } = validInput(fixture, {
      signal: controller.signal,
      resolveTxt: () => {
        markStarted();
        deferred = boundedDeferred([["iss=accounts.example.com"]], 250);
        controller.abort("DO_NOT_EXPOSE");
        return deferred.promise;
      },
    });

    let result: Result<VerifiedEmail>;
    try {
      const pending = verifyEmailToken(input);
      result = await withinFixtureWatchdogs(callbackStarted, pending, 1_000);
    } finally {
      deferred?.cleanup();
    }

    assertFailure(result, "dns", "REQUEST_ABORTED");
    assert.deepEqual(fetchCalls, []);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
    assert.equal(deferred?.fallbackReached(), false);
  });

  void it("checks the overall deadline after DNS semantic processing", async (t) => {
    const fixture = await createTokenFixture();
    const timeoutMs = 1_000;
    let elapsed = 0;
    t.mock.method(performance, "now", () => elapsed);
    const records: string[][] = [];
    Object.defineProperty(records, 0, {
      get() {
        // Expire after parsing the TXT response, before reporting the mismatch.
        queueMicrotask(() => {
          elapsed = timeoutMs;
        });
        return ["iss=other.example.com"];
      },
    });
    const { input, fetchCalls } = validInput(fixture, {
      timeoutMs,
      resolveTxt: () => Promise.resolve(records),
    });

    const result = await withinWatchdog(verifyEmailToken(input), 1_000);

    assertFailure(result, "dns", "REQUEST_TIMEOUT");
    assert.deepEqual(fetchCalls, []);
  });

  void it("prefers caller cancellation after DNS semantic processing", async () => {
    const fixture = await createTokenFixture();
    const controller = new AbortController();
    const hostileRecords = new Proxy([["iss=accounts.example.com"]], {
      get(target, property, receiver) {
        if (property === "length") {
          controller.abort("DO_NOT_EXPOSE");
          throw new Error("records unavailable");
        }
        const value: unknown = Reflect.get(target, property, receiver);
        return value;
      },
    });
    const { input, fetchCalls } = validInput(fixture, {
      signal: controller.signal,
      resolveTxt: () => Promise.resolve(hostileRecords),
    });

    const result = await verifyEmailToken(input);

    assertFailure(result, "dns", "REQUEST_ABORTED");
    assert.deepEqual(fetchCalls, []);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  void it("checks cancellation after token parsing before starting DNS", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const controller = new AbortController();
    const { input, dnsCalls, fetchCalls } = validInput(fixture, {
      signal: controller.signal,
    });
    queueMicrotask(() => {
      controller.abort("DO_NOT_EXPOSE");
    });

    const result = await verifyEmailToken(input);

    assertFailure(result, "parse", "REQUEST_ABORTED");
    assert.deepEqual(dnsCalls, []);
    assert.deepEqual(fetchCalls, []);
  });

  void it("checks cancellation after expected-values validation", async () => {
    const fixture = await createTokenFixture();
    const controller = new AbortController();
    const { input, dnsCalls, fetchCalls } = validInput(fixture, {
      signal: controller.signal,
      now: () => {
        controller.abort("DO_NOT_EXPOSE");
        return nowEpochSeconds * 1_000;
      },
    });

    const result = await verifyEmailToken(input);

    assertFailure(result, "expected-values", "REQUEST_ABORTED");
    assert.deepEqual(dnsCalls, []);
    assert.deepEqual(fetchCalls, []);
  });

  void it("observes queued cancellation before key-binding preflight", async () => {
    const fixture = await createTokenFixture();
    const controller = new AbortController();
    let nowCalls = 0;
    const { input, dnsCalls, hostCalls, fetchCalls } = validInput(fixture, {
      signal: controller.signal,
      now: () => {
        nowCalls += 1;
        queueMicrotask(() => {
          controller.abort("DO_NOT_EXPOSE");
        });
        return nowEpochSeconds * 1_000;
      },
    });

    const result = await withinWatchdog(verifyEmailToken(input), 1_000);

    assert.equal(nowCalls, 1);
    assertFailure(result, "key-binding", "REQUEST_ABORTED");
    assert.deepEqual(dnsCalls, []);
    assert.deepEqual(hostCalls, []);
    assert.deepEqual(fetchCalls, []);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  for (const stage of ["dns", "issuer"] as const) {
    void it(`prefers cancellation while reporting a failed ${stage} lookup`, async () => {
      const controller = new AbortController();
      const failure = new Error();
      Object.defineProperty(failure, "message", {
        get() {
          controller.abort("DO_NOT_EXPOSE");
          return "lookup failed";
        },
      });
      const failLookup = () => Promise.reject(failure);
      const { input, fetchCalls } = validInput(await createTokenFixture(), {
        signal: controller.signal,
        ...(stage === "dns"
          ? { resolveTxt: failLookup }
          : { resolveHost: failLookup }),
      });

      const result = await verifyEmailToken(input);

      assertFailure(result, stage, "REQUEST_ABORTED");
      assert.deepEqual(fetchCalls, []);
    });
  }

  void it("passes resolveHost failures through the issuer stage", async () => {
    const fixture = await createTokenFixture();
    let resolveCalls = 0;
    const { input, fetchCalls } = validInput(fixture, {
      resolveHost: () => {
        resolveCalls += 1;
        return Promise.reject(new Error("lookup failed"));
      },
    });

    const result = await verifyEmailToken(input);

    assertFailure(result, "issuer", "METADATA_FETCH_FAILED", "present");
    assert.equal(resolveCalls, 1);
    assert.deepEqual(fetchCalls, []);
  });

  void it("returns input failures for malformed and hostile input", async () => {
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("hostile getter");
        },
      },
    );

    for (const input of [undefined, null, {}, hostile]) {
      // @ts-expect-error Exercise the runtime boundary with invalid JS input.
      const result = await verifyEmailToken(input);
      assertFailure(result, "input", "INVALID_INPUT", "present");
    }
  });

  void it("contains throwing public getters and omits an undefined cause", async () => {
    const undefinedCause: unknown = undefined;
    const cases: readonly [unknown, string, string | undefined][] = [
      [
        new Proxy(
          {},
          {
            get() {
              throw new Error("getter exploded");
            },
          },
        ),
        "Email token verification could not complete safely.",
        "getter exploded",
      ],
      [
        new Proxy(
          {},
          {
            get() {
              throw undefinedCause;
            },
          },
        ),
        "Email token verification could not complete safely.",
        undefined,
      ],
    ];

    for (const [input, message, cause] of cases) {
      // @ts-expect-error Exercise the hostile JavaScript input boundary.
      const result = await verifyEmailToken(input);
      assertVerificationError(result, {
        stage: "input",
        code: "INVALID_INPUT",
        ...(cause === undefined
          ? { cause: "absent" as const }
          : { cause: "present" as const }),
      });
      assert.equal(result.error.message, message);
      if (cause !== undefined) assert.equal(result.error.cause, cause);
    }

    // @ts-expect-error Exercise ordinary schema rejection for incomplete input.
    const schemaFailure = await verifyEmailToken({});
    assertVerificationError(schemaFailure, {
      stage: "input",
      code: "INVALID_INPUT",
      cause: "present",
    });
    assert.match(schemaFailure.error.message, /input is invalid/i);
  });

  void it("rejects raw ASCII whitespace and controls in the caller audience before dependencies run", async () => {
    const fixture = await createTokenFixture();

    for (const character of normalizationAcceptedAsciiControls) {
      const { input, dnsCalls, fetchCalls } = validInput(fixture, {
        audience: `https://rp.example${character}.com`,
      });
      const result = await verifyEmailToken(input);

      assertFailure(result, "expected-values", "AUDIENCE_MISMATCH");
      assert.deepEqual(dnsCalls, []);
      assert.deepEqual(fetchCalls, []);
    }
  });

  void it("rejects raw ASCII whitespace and controls in a signed KB audience before dependencies run", async () => {
    for (const character of normalizationAcceptedAsciiControls) {
      const fixture = await createTokenFixture({
        audience: `https://rp.example${character}.com`,
      });
      const { input, dnsCalls, fetchCalls } = validInput(fixture, {
        audience: "https://rp.example.com",
      });
      const result = await verifyEmailToken(input);

      assertFailure(result, "expected-values", "AUDIENCE_MISMATCH");
      assert.deepEqual(dnsCalls, []);
      assert.deepEqual(fetchCalls, []);
    }
  });

  void it("propagates every parse and expected-values error code before dependencies run", async () => {
    const fixture = await createTokenFixture();
    const unmatchedDisclosure = Buffer.from(
      JSON.stringify(["salt", "other", "value"]),
    ).toString("base64url");
    const disclosureToken = `${fixture.evt}~${unmatchedDisclosure}~${fixture.kb}`;
    const unverifiedFixture = await createTokenFixture({
      emailVerified: false,
    });
    const expiredFixture = await createTokenFixture({
      evtIssuedAt: nowEpochSeconds - 361,
      kbIssuedAt: nowEpochSeconds - 361,
    });
    const futureFixture = await createTokenFixture({
      evtIssuedAt: nowEpochSeconds + 61,
      kbIssuedAt: nowEpochSeconds + 61,
    });
    const cases: readonly [
      Record<string, unknown>,
      VerificationStage,
      VerificationErrorCode,
    ][] = [
      [
        { ...validInput(fixture).input, token: "malformed" },
        "parse",
        "TOKEN_MALFORMED",
      ],
      [
        { ...validInput(fixture).input, token: disclosureToken },
        "parse",
        "DISCLOSURE_INVALID",
      ],
      [
        { ...validInput(fixture).input, email: "other@example.com" },
        "expected-values",
        "EMAIL_MISMATCH",
      ],
      [
        validInput(unverifiedFixture).input,
        "expected-values",
        "EMAIL_NOT_VERIFIED",
      ],
      [
        { ...validInput(fixture).input, nonce: "wrong-nonce" },
        "expected-values",
        "NONCE_MISMATCH",
      ],
      [
        { ...validInput(fixture).input, audience: "https://other.example.com" },
        "expected-values",
        "AUDIENCE_MISMATCH",
      ],
      [validInput(expiredFixture).input, "expected-values", "TOKEN_EXPIRED"],
      [
        validInput(futureFixture).input,
        "expected-values",
        "TOKEN_NOT_YET_VALID",
      ],
      [
        {
          ...validInput(fixture).input,
          now: () => {
            throw new Error("clock failed");
          },
        },
        "expected-values",
        "INVALID_INPUT",
      ],
    ];

    for (const [input, stage, code] of cases) {
      let dnsCalls = 0;
      let hostCalls = 0;
      let fetchCalls = 0;
      // @ts-expect-error Exercise staged runtime failures from a dynamic input.
      const result = await verifyEmailToken({
        ...input,
        resolveTxt: () => {
          dnsCalls += 1;
          throw new Error("DNS must not run");
        },
        resolveHost: () => {
          hostCalls += 1;
          throw new Error("hostname resolution must not run");
        },
        fetch: () => {
          fetchCalls += 1;
          throw new Error("Fetch must not run");
        },
      });
      assertFailure(
        result,
        stage,
        code,
        (stage === "expected-values" && code === "INVALID_INPUT") ||
          (stage === "parse" && code === "DISCLOSURE_INVALID")
          ? "present"
          : "absent",
      );
      assert.equal(dnsCalls, 0);
      assert.equal(hostCalls, 0);
      assert.equal(fetchCalls, 0);
    }
  });

  void it("propagates every DNS error code and never fetches after DNS failure", async () => {
    const fixture = await createTokenFixture();
    const cases: readonly [() => Promise<string[][]>, VerificationErrorCode][] =
      [
        [() => Promise.reject(new Error("offline")), "DNS_LOOKUP_FAILED"],
        [() => Promise.resolve([]), "DNS_DELEGATION_MISSING"],
        [
          () =>
            Promise.resolve([
              ["iss=accounts.example.com"],
              ["iss=backup.example.com"],
            ]),
          "DNS_DELEGATION_AMBIGUOUS",
        ],
        [() => Promise.resolve([["iss=other.example.com"]]), "ISSUER_MISMATCH"],
      ];

    for (const [resolveTxt, code] of cases) {
      const dnsCalls: string[] = [];
      const hostCalls: string[] = [];
      let fetchCalls = 0;
      const result = await verifyEmailToken({
        ...validInput(fixture).input,
        resolveTxt: (hostname: string) => {
          dnsCalls.push(hostname);
          return resolveTxt();
        },
        resolveHost: (hostname: string) => {
          hostCalls.push(hostname);
          return publicResolveHost();
        },
        fetch: () => {
          fetchCalls += 1;
          throw new Error("Fetch must not run");
        },
      });
      assertFailure(
        result,
        "dns",
        code,
        code === "DNS_LOOKUP_FAILED" ? "present" : "absent",
      );
      assert.deepEqual(dnsCalls, ["_email-verification.example.com"]);
      assert.deepEqual(hostCalls, []);
      assert.equal(fetchCalls, 0);
    }
  });

  void it("propagates every issuer error code with ordered, bounded Fetch calls", async () => {
    const fixture = await createTokenFixture();
    const invalidEvt = await fixture.rebuildToken({
      evtCompact: mutateSignature(fixture.evt),
    });
    const cases: readonly [
      string,
      Record<string, Response | (() => Response | Promise<Response>)>,
      VerificationErrorCode,
      readonly string[],
      readonly string[],
    ][] = [
      [
        fixture.token,
        { [metadataUrl]: () => new Response("DO_NOT_LEAK", { status: 503 }) },
        "METADATA_FETCH_FAILED",
        [metadataUrl],
        ["accounts.example.com"],
      ],
      [
        fixture.token,
        {
          [metadataUrl]: () =>
            jsonResponse(metadata({ issuer: "https://other.example.com" })),
        },
        "METADATA_INVALID",
        [metadataUrl],
        ["accounts.example.com"],
      ],
      [
        fixture.token,
        { [metadataUrl]: () => jsonResponse({}) },
        "METADATA_INVALID",
        [metadataUrl],
        ["accounts.example.com"],
      ],
      [
        fixture.token,
        {
          [metadataUrl]: () => jsonResponse(metadata()),
          [jwksUrl]: () => new Response("DO_NOT_LEAK", { status: 503 }),
        },
        "JWKS_FETCH_FAILED",
        [metadataUrl, jwksUrl],
        ["accounts.example.com", "keys.accounts.example.com"],
      ],
      [
        fixture.token,
        {
          [metadataUrl]: () => jsonResponse(metadata()),
          [jwksUrl]: () => jsonResponse({ keys: [] }),
        },
        "JWKS_INVALID",
        [metadataUrl, jwksUrl],
        ["accounts.example.com", "keys.accounts.example.com"],
      ],
      [
        fixture.token,
        {
          [metadataUrl]: () =>
            jsonResponse(metadata({ signing_alg_values_supported: ["ES256"] })),
        },
        "ALGORITHM_UNSUPPORTED",
        [metadataUrl],
        ["accounts.example.com"],
      ],
      [
        invalidEvt.token,
        validRoutes(fixture),
        "EVT_SIGNATURE_INVALID",
        [metadataUrl, jwksUrl],
        ["accounts.example.com", "keys.accounts.example.com"],
      ],
    ];

    for (const [
      token,
      routes,
      code,
      expectedCalls,
      expectedHostCalls,
    ] of cases) {
      const network = createFetchFixture(routes);
      const dnsCalls: string[] = [];
      const hostCalls: string[] = [];
      const result = await verifyEmailToken({
        ...validInput(fixture).input,
        token,
        resolveTxt: (hostname) => {
          dnsCalls.push(hostname);
          return Promise.resolve([["iss=accounts.example.com"]]);
        },
        resolveHost: (hostname) => {
          hostCalls.push(hostname);
          return publicResolveHost();
        },
        fetch: network.fetch,
      });
      assertFailure(result, "issuer", code);
      assert.deepEqual(dnsCalls, ["_email-verification.example.com"]);
      assert.deepEqual(hostCalls, expectedHostCalls);
      assert.deepEqual(network.calls, expectedCalls);
      assert.equal(JSON.stringify(result).includes("DO_NOT_LEAK"), false);
    }
  });

  void it("contains rejected Fetch callbacks", async () => {
    const fixture = await createTokenFixture();
    const result = await verifyEmailToken({
      ...validInput(fixture).input,
      fetch: () => Promise.reject(new Error("offline")),
    });

    assertFailure(result, "issuer", "METADATA_FETCH_FAILED", "present");
  });

  void it("rejects every key-binding failure before network access", async () => {
    const fixture = await createTokenFixture();
    const unrelatedHolder = await generateKeyPair("Ed25519");
    const badSignature = await fixture.rebuildToken({
      kbSigningKey: unrelatedHolder.privateKey,
    });
    const badHash = await fixture.rebuildToken({
      sdHashPresentation: "different-presentation~",
    });

    for (const [token, code, cause] of [
      [badSignature.token, "KB_SIGNATURE_INVALID", "present"],
      [badHash.token, "SD_HASH_MISMATCH", "absent"],
    ] as const) {
      const { input, dnsCalls, hostCalls, fetchCalls } = validInput(fixture, {
        token,
      });
      const result = await verifyEmailToken(input);

      assertFailure(result, "key-binding", code, cause);
      assert.deepEqual(dnsCalls, []);
      assert.deepEqual(hostCalls, []);
      assert.deepEqual(fetchCalls, []);
    }
  });

  void it("returns a key-binding failure before throwing network dependencies run", async () => {
    const fixture = await createTokenFixture();
    const unrelatedHolder = await generateKeyPair("Ed25519");
    const badSignature = await fixture.rebuildToken({
      kbSigningKey: unrelatedHolder.privateKey,
    });
    let dependencyCalls = 0;

    const result = await verifyEmailToken({
      ...validInput(fixture).input,
      token: badSignature.token,
      resolveTxt: () => {
        dependencyCalls += 1;
        throw new Error("DNS must not run");
      },
      resolveHost: () => {
        dependencyCalls += 1;
        throw new Error("hostname resolution must not run");
      },
      fetch: () => {
        dependencyCalls += 1;
        throw new Error("Fetch must not run");
      },
    });

    assertFailure(result, "key-binding", "KB_SIGNATURE_INVALID", "present");
    assert.equal(dependencyCalls, 0);
  });

  for (const issuer of ["https://accounts.example.com/path", "localhost"]) {
    void it(`rejects the issuer ${issuer} before network access`, async () => {
      const fixture = await createTokenFixture({ issuer });
      const { input, dnsCalls, hostCalls, fetchCalls } = validInput(fixture);

      const result = await verifyEmailToken(input);

      assertFailure(result, "key-binding", "INVALID_INPUT");
      assert.deepEqual(dnsCalls, []);
      assert.deepEqual(hostCalls, []);
      assert.deepEqual(fetchCalls, []);
    });
  }
});

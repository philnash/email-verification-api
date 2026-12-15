import assert from "node:assert/strict";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { parseToken } from "../src/parse-token.js";
import type { ParsedToken } from "../src/schemas.js";
import { validateExpectedValues } from "../src/validate-expected-values.js";
import { assertVerificationError } from "./helpers/assert-result.js";
import {
  createTokenFixture,
  type TokenFixtureOptions,
} from "./helpers/token-fixture.js";

const nowEpochSeconds = 1_800_000_000;
const now = () => nowEpochSeconds * 1_000;
const normalizationAcceptedAsciiControls = ["\t", "\r", "\n"];

async function createParsedToken(options: TokenFixtureOptions = {}): Promise<{
  parsed: ParsedToken;
  email: string;
  nonce: string;
  audience: string;
}> {
  const fixture = await createTokenFixture(options);
  const result = await parseToken(fixture.token);
  assert.equal(result.ok, true);
  return { parsed: result.value, ...fixture };
}

function expectedInput(fixture: Awaited<ReturnType<typeof createParsedToken>>) {
  return {
    token: fixture.parsed,
    email: fixture.email,
    nonce: fixture.nonce,
    audience: fixture.audience,
    now,
  };
}

function assertExpectedValuesError(
  result: Parameters<typeof assertVerificationError>[0],
  code: Parameters<typeof assertVerificationError>[1]["code"],
  cause?: "present" | "absent",
  context?: string,
): void {
  assertVerificationError(
    result,
    {
      stage: "expected-values",
      code,
      ...(cause === undefined ? {} : { cause }),
    },
    context,
  );
}

function withIssuedAt(
  token: ParsedToken,
  target: "evt" | "kb",
  issuedAt: number,
): ParsedToken {
  if (target === "evt") {
    return {
      ...token,
      evt: {
        ...token.evt,
        rawClaims: { ...token.evt.rawClaims, iat: issuedAt },
        claims: { ...token.evt.claims, iat: issuedAt },
      },
    };
  }

  return {
    ...token,
    kb: {
      ...token.kb,
      claims: { ...token.kb.claims, iat: issuedAt },
    },
  };
}

void describe("validateExpectedValues", () => {
  void it("accepts valid values using the default timing configuration", async () => {
    const fixture = await createParsedToken();
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      email: "USER@example.com",
    });

    assert.equal(result.ok, true);
    assert.equal(result.value.email, "user@example.com");
    assert.equal(result.value.audience, "https://rp.example.com");
    assert.equal(result.value.maxTokenAgeSeconds, 300);
    assert.equal(result.value.clockToleranceSeconds, 60);
    assert.equal(result.value.nowEpochSeconds, nowEpochSeconds);
    assert.deepEqual(result.value.token, fixture.parsed);
  });

  void it("rejects invalid public input without throwing", async () => {
    const fixture = await createParsedToken();
    const invalidInputs: unknown[] = [
      undefined,
      null,
      {},
      { ...expectedInput(fixture), token: null },
      { ...expectedInput(fixture), nonce: "" },
      { ...expectedInput(fixture), email: "not-an-email" },
      { ...expectedInput(fixture), audience: "not-a-url" },
      { ...expectedInput(fixture), maxTokenAgeSeconds: -1 },
      { ...expectedInput(fixture), maxTokenAgeSeconds: Number.NaN },
      {
        ...expectedInput(fixture),
        maxTokenAgeSeconds: Number.POSITIVE_INFINITY,
      },
      { ...expectedInput(fixture), clockToleranceSeconds: -1 },
      { ...expectedInput(fixture), clockToleranceSeconds: Number.NaN },
      {
        ...expectedInput(fixture),
        clockToleranceSeconds: Number.POSITIVE_INFINITY,
      },
      { ...expectedInput(fixture), now: "not-a-function" },
    ];

    for (const input of invalidInputs) {
      assert.doesNotThrow(() => {
        assertExpectedValuesError(
          validateExpectedValues(input),
          "INVALID_INPUT",
          "present",
        );
      });
    }
  });

  void it("returns invalid input when reading an input property throws", async () => {
    const fixture = await createParsedToken();
    const input = Object.defineProperty(expectedInput(fixture), "now", {
      enumerable: true,
      get() {
        throw new Error("input unavailable");
      },
    });

    assert.doesNotThrow(() => {
      assertExpectedValuesError(
        validateExpectedValues(input),
        "INVALID_INPUT",
        "present",
      );
    });
  });

  void it("rejects invalid clock results without throwing", async () => {
    const fixture = await createParsedToken();
    const invalidClockReturns: (() => unknown)[] = [
      () => "not-a-number",
      () => Number.NaN,
      () => Number.POSITIVE_INFINITY,
      () => -1,
    ];

    for (const invalidNow of invalidClockReturns) {
      assert.doesNotThrow(() => {
        const result = validateExpectedValues({
          ...expectedInput(fixture),
          now: invalidNow,
        });
        assertExpectedValuesError(result, "INVALID_INPUT", "present");
        assert.equal(result.ok, false);
        assert.match(result.error.message, /clock/i);
      });
    }
  });

  void it("rejects a throwing clock without throwing", async () => {
    const fixture = await createParsedToken();

    assert.doesNotThrow(() => {
      const result = validateExpectedValues({
        ...expectedInput(fixture),
        now: () => {
          throw new Error("clock unavailable");
        },
      });
      assertExpectedValuesError(result, "INVALID_INPUT", "present");
      assert.equal(result.ok, false);
      assert.equal(result.error.cause, "clock unavailable");
      assert.match(result.error.message, /clock/i);
    });
  });

  void it("reports a throwing clock before later validation failures", async () => {
    const fixture = await createParsedToken();
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      email: "different@example.com",
      now: () => {
        throw new Error("clock unavailable");
      },
    });

    assertExpectedValuesError(result, "INVALID_INPUT", "present");
    assert.equal(result.ok, false);
    assert.equal(result.error.cause, "clock unavailable");
    assert.match(result.error.message, /clock/i);
  });

  void it("preserves an absent cause when the clock throws undefined", async () => {
    const fixture = await createParsedToken();
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      now: () => {
        // This intentionally exercises the callback's optional-cause branch.
        // eslint-disable-next-line @typescript-eslint/no-unsafe-return
        return Reflect.get(
          new Proxy(
            {},
            {
              get() {
                // eslint-disable-next-line @typescript-eslint/only-throw-error
                throw undefined;
              },
            },
          ),
          "time",
        );
      },
    });

    assertExpectedValuesError(result, "INVALID_INPUT", "absent");
  });

  void it("rejects an email mismatch", async () => {
    const fixture = await createParsedToken();
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      email: "other@example.com",
    });

    assertExpectedValuesError(result, "EMAIL_MISMATCH", "absent");
  });

  void it("rejects a schema-valid unverified email claim", async () => {
    const fixture = await createParsedToken({ emailVerified: false });
    const result = validateExpectedValues(expectedInput(fixture));

    assertExpectedValuesError(result, "EMAIL_NOT_VERIFIED", "absent");
  });

  void it("compares the nonce exactly", async () => {
    const fixture = await createParsedToken();
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      nonce: "EXAMPLE-NONCE",
    });

    assertExpectedValuesError(result, "NONCE_MISMATCH", "absent");
  });

  void it("canonicalizes audience host casing and default ports", async () => {
    const fixture = await createParsedToken({
      audience: "https://RP.Example.com:443",
    });
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      audience: "https://rp.example.com",
    });

    assert.equal(result.ok, true);
    assert.equal(result.value.audience, "https://rp.example.com");
  });

  void it("accepts matching HTTP(S) origins and rejects matching unsupported schemes", async () => {
    const cases = [
      {
        name: "HTTPS origin",
        audience: "https://rp.example.com",
        accepted: true,
      },
      {
        name: "HTTP origin",
        audience: "http://rp.example.com",
        accepted: true,
      },
      {
        name: "FTP origin",
        audience: "ftp://rp.example.com",
        accepted: false,
      },
    ] as const;

    for (const testCase of cases) {
      const fixture = await createParsedToken({ audience: testCase.audience });
      const result = validateExpectedValues({
        ...expectedInput(fixture),
        audience: testCase.audience,
      });

      if (testCase.accepted) {
        assert.equal(result.ok, true, testCase.name);
        assert.equal(result.value.audience, testCase.audience, testCase.name);
      } else {
        assertExpectedValuesError(
          result,
          "AUDIENCE_MISMATCH",
          "absent",
          testCase.name,
        );
      }
    }
  });

  void it("rejects audience origin mismatches", async () => {
    const fixture = await createParsedToken();
    const mismatches = [
      "http://rp.example.com",
      "https://other.example.com",
      "https://rp.example.com:8443",
      "https://subdomain.rp.example.com",
    ];

    for (const audience of mismatches) {
      assertExpectedValuesError(
        validateExpectedValues({ ...expectedInput(fixture), audience }),
        "AUDIENCE_MISMATCH",
        "absent",
      );
    }
  });

  void it("rejects invalid expected audience forms", async () => {
    const fixture = await createParsedToken();
    const invalidAudiences = [
      "https://rp.example.com/path",
      "https://rp.example.com?query=value",
      "https://rp.example.com#fragment",
      "https://user:password@rp.example.com",
      "ftp://rp.example.com",
    ];

    for (const audience of invalidAudiences) {
      assertExpectedValuesError(
        validateExpectedValues({ ...expectedInput(fixture), audience }),
        "AUDIENCE_MISMATCH",
        "absent",
      );
    }
  });

  void it("rejects invalid token audience forms", async () => {
    const invalidAudiences = [
      "https://rp.example.com/path",
      "https://rp.example.com?query=value",
      "https://rp.example.com#fragment",
      "https://user:password@rp.example.com",
      "ftp://rp.example.com",
    ];

    for (const audience of invalidAudiences) {
      const fixture = await createParsedToken({ audience });
      assertExpectedValuesError(
        validateExpectedValues({
          ...expectedInput(fixture),
          audience: "https://rp.example.com",
        }),
        "AUDIENCE_MISMATCH",
        "absent",
      );
    }
  });

  void it("reports origin guidance for disallowed audience forms", async () => {
    const fixture = await createParsedToken();
    const expectedAudienceResult = validateExpectedValues({
      ...expectedInput(fixture),
      audience: "https://rp.example.com/path",
    });
    assertExpectedValuesError(
      expectedAudienceResult,
      "AUDIENCE_MISMATCH",
      "absent",
      "expected audience",
    );
    assert.equal(expectedAudienceResult.ok, false);
    assert.match(expectedAudienceResult.error.message, /origin/i);

    const tokenAudienceFixture = await createParsedToken();
    const tokenAudienceResult = validateExpectedValues({
      ...expectedInput(tokenAudienceFixture),
      token: {
        ...tokenAudienceFixture.parsed,
        kb: {
          ...tokenAudienceFixture.parsed.kb,
          claims: {
            ...tokenAudienceFixture.parsed.kb.claims,
            aud: "https://rp.example.com/path",
          },
        },
      },
    });
    assertExpectedValuesError(
      tokenAudienceResult,
      "AUDIENCE_MISMATCH",
      "absent",
      "token audience",
    );
    assert.equal(tokenAudienceResult.ok, false);
    assert.match(tokenAudienceResult.error.message, /origin/i);
  });

  void it("rejects raw ASCII whitespace and controls in the expected audience", async () => {
    const fixture = await createParsedToken();

    for (const character of normalizationAcceptedAsciiControls) {
      const result = validateExpectedValues({
        ...expectedInput(fixture),
        audience: `https://rp.example${character}.com`,
      });

      assertExpectedValuesError(result, "AUDIENCE_MISMATCH", "absent");
    }
  });

  void it("rejects raw ASCII whitespace and controls in the KB audience", async () => {
    for (const character of normalizationAcceptedAsciiControls) {
      const fixture = await createParsedToken({
        audience: `https://rp.example${character}.com`,
      });
      const result = validateExpectedValues({
        ...expectedInput(fixture),
        audience: "https://rp.example.com",
      });

      assertExpectedValuesError(result, "AUDIENCE_MISMATCH", "absent");
    }
  });

  void it("rejects a normalized clock outside the safe integer range", async () => {
    const fixture = await createParsedToken();
    const issuedAt = Number.MAX_SAFE_INTEGER;
    const unsafeEpochSeconds = issuedAt + 1;
    const evtToken = withIssuedAt(fixture.parsed, "evt", issuedAt);
    const token = withIssuedAt(evtToken, "kb", issuedAt);

    const result = validateExpectedValues({
      ...expectedInput(fixture),
      token,
      now: () => unsafeEpochSeconds * 1_000,
    });

    assertExpectedValuesError(result, "INVALID_INPUT", "present");
  });

  const timestampTargets: readonly ("evt" | "kb")[] = ["evt", "kb"];
  for (const target of timestampTargets) {
    void it(`accepts ${target.toUpperCase()} timestamps at and inside the old boundary`, async () => {
      const fixture = await createParsedToken();

      for (const issuedAt of [nowEpochSeconds - 360, nowEpochSeconds - 359]) {
        const token = withIssuedAt(fixture.parsed, target, issuedAt);
        const result = validateExpectedValues({
          ...expectedInput(fixture),
          token,
        });
        assert.equal(result.ok, true);
      }
    });

    void it(`rejects ${target.toUpperCase()} timestamps one second outside the old boundary`, async () => {
      const fixture = await createParsedToken();
      const token = withIssuedAt(fixture.parsed, target, nowEpochSeconds - 361);
      const result = validateExpectedValues({
        ...expectedInput(fixture),
        token,
      });

      assertExpectedValuesError(result, "TOKEN_EXPIRED", "absent");
    });

    void it(`accepts ${target.toUpperCase()} timestamps at and inside the future boundary`, async () => {
      const fixture = await createParsedToken();

      for (const issuedAt of [nowEpochSeconds + 60, nowEpochSeconds + 59]) {
        const token = withIssuedAt(fixture.parsed, target, issuedAt);
        const result = validateExpectedValues({
          ...expectedInput(fixture),
          token,
        });
        assert.equal(result.ok, true);
      }
    });

    void it(`rejects ${target.toUpperCase()} timestamps one second outside the future boundary`, async () => {
      const fixture = await createParsedToken();
      const token = withIssuedAt(fixture.parsed, target, nowEpochSeconds + 61);
      const result = validateExpectedValues({
        ...expectedInput(fixture),
        token,
      });

      assertExpectedValuesError(result, "TOKEN_NOT_YET_VALID", "absent");
    });
  }

  void it("identifies the token in time-boundary failures", async () => {
    for (const [target, label] of [
      ["evt", "EVT"],
      ["kb", "KB-JWT"],
    ] as const) {
      for (const [iat, code] of [
        [nowEpochSeconds - 361, "TOKEN_EXPIRED"],
        [nowEpochSeconds + 61, "TOKEN_NOT_YET_VALID"],
      ] as const) {
        const fixture = await createParsedToken();
        const result = validateExpectedValues({
          ...expectedInput(fixture),
          token: withIssuedAt(fixture.parsed, target, iat),
        });
        assertExpectedValuesError(result, code, "absent");
        assert.equal(result.ok, false);
        assert.ok(result.error.message.includes(label));
      }
    }
  });

  void it("uses custom maximum age and clock tolerance values", async () => {
    const fixture = await createParsedToken();
    const evtAtCustomOldBoundary = withIssuedAt(
      fixture.parsed,
      "evt",
      nowEpochSeconds - 25,
    );
    const token = withIssuedAt(
      evtAtCustomOldBoundary,
      "kb",
      nowEpochSeconds + 5,
    );
    const result = validateExpectedValues({
      ...expectedInput(fixture),
      token,
      maxTokenAgeSeconds: 20,
      clockToleranceSeconds: 5,
    });

    assert.equal(result.ok, true);
    assert.equal(result.value.maxTokenAgeSeconds, 20);
    assert.equal(result.value.clockToleranceSeconds, 5);
  });

  void it("applies generated age and tolerance windows independently to both tokens", async () => {
    const fixture = await createParsedToken();
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 3600 }),
        fc.integer({ min: 0, max: 300 }),
        fc.constantFrom("evt" as const, "kb" as const),
        fc.constantFrom("old" as const, "future" as const),
        fc.constantFrom(-1, 0, 1),
        (
          maxTokenAgeSeconds,
          clockToleranceSeconds,
          target,
          boundary,
          delta,
        ) => {
          // These are the endpoints of the allowed issued-at interval.
          const earliest =
            nowEpochSeconds - maxTokenAgeSeconds - clockToleranceSeconds;
          const latest = nowEpochSeconds + clockToleranceSeconds;
          const issuedAt = (boundary === "old" ? earliest : latest) + delta;
          const result = validateExpectedValues({
            ...expectedInput(fixture),
            token: withIssuedAt(fixture.parsed, target, issuedAt),
            maxTokenAgeSeconds,
            clockToleranceSeconds,
          });
          if (issuedAt >= earliest && issuedAt <= latest) {
            assert.equal(result.ok, true);
            assert.equal(result.value.maxTokenAgeSeconds, maxTokenAgeSeconds);
            assert.equal(
              result.value.clockToleranceSeconds,
              clockToleranceSeconds,
            );
          } else {
            assertExpectedValuesError(
              result,
              issuedAt < earliest ? "TOKEN_EXPIRED" : "TOKEN_NOT_YET_VALID",
              "absent",
            );
            assert.equal(result.ok, false);
            assert.ok(
              result.error.message.includes(
                target === "evt" ? "EVT" : "KB-JWT",
              ),
            );
          }
        },
      ),
      {
        ...propertyParameters,
        examples: [
          [20, 5, "evt", "old", -1],
          [20, 5, "kb", "future", 1],
          [20, 5, "evt", "future", 1],
          [0, 0, "kb", "old", 0],
        ],
      },
    );
  });
});

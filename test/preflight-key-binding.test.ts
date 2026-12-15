import assert from "node:assert/strict";
import crypto, { createHash } from "node:crypto";
import { syncBuiltinESMExports } from "node:module";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { dnsLabel } from "./helpers/property-arbitraries.js";
import { generateKeyPair } from "jose";
import { parseToken } from "../src/parse-token.js";
import { preflightKeyBinding } from "../src/preflight-key-binding.js";
import type { Result, VerificationErrorCode } from "../src/result.js";
import type {
  ExpectedValuesValidatedToken,
  PublicJwk,
} from "../src/schemas.js";
import { validateExpectedValues } from "../src/validate-expected-values.js";
import {
  createTokenFixture,
  type SigningAlgorithm,
} from "./helpers/token-fixture.js";

const nowEpochSeconds = 1_800_000_000;
type TokenFixture = Awaited<ReturnType<typeof createTokenFixture>>;

void it("binds generated nonces and presentations to the exact holder signature and hash", async () => {
  const fixture = await createTokenFixture();
  await fc.assert(
    fc.asyncProperty(
      dnsLabel,
      fc.constantFrom("signature", "hash"),
      async (nonce, corruption) => {
        const presentation = fixture.presentation;
        const payload = {
          aud: fixture.audience,
          nonce,
          iat: fixture.kbIssuedAt,
          sd_hash: createHash("sha256")
            .update(presentation)
            .digest("base64url"),
        };
        const valid = await fixture.rebuildToken({ kbPayload: payload });
        const expected = await createExpectedValuesToken(valid.token, {
          ...fixture,
          nonce,
        });
        const success = await preflightKeyBinding({ token: expected });
        assert.equal(success.ok, true);
        const signature = valid.kb.split(".")[2];
        assert.ok(signature);
        const broken =
          corruption === "hash"
            ? await fixture.rebuildToken({
                kbPayload: {
                  ...payload,
                  sd_hash: createHash("sha256")
                    .update(presentation + nonce)
                    .digest("base64url"),
                },
              })
            : {
                token:
                  valid.presentation +
                  replaceCompactPart(valid.kb, 2, mutateSignature(signature)),
              };
        const result = await preflightKeyBinding({
          token: await createExpectedValuesToken(broken.token, {
            ...fixture,
            nonce,
          }),
        });
        assertVerificationError(
          result,
          corruption === "hash" ? "SD_HASH_MISMATCH" : "KB_SIGNATURE_INVALID",
        );
      },
    ),
    { ...propertyParameters, numRuns: 100 },
  );
});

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

function assertVerificationError(
  result: Result<unknown>,
  code: VerificationErrorCode,
  messageFragment?: string,
): void {
  assert.equal(result.ok, false);
  assert.equal(result.error.stage, "key-binding");
  assert.equal(result.error.code, code);
  if (messageFragment !== undefined) {
    assert.ok(result.error.message.includes(messageFragment));
  }
}

function replaceCompactPart(
  compact: string,
  partIndex: number,
  replacement: string,
): string {
  const parts = compact.split(".");
  assert.equal(parts.length, 3);
  parts[partIndex] = replacement;
  return parts.join(".");
}

function encodeJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function withKb(fixture: TokenFixture, kb: string): string {
  return `${fixture.presentation}${kb}`;
}

function mutateSignature(signature: string): string {
  const first = signature[0];
  assert.notEqual(first, undefined);
  return `${first === "A" ? "B" : "A"}${signature.slice(1)}`;
}

void describe("preflightKeyBinding", () => {
  const algorithms: readonly SigningAlgorithm[] = [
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
  ];

  for (const algorithm of algorithms) {
    void it(`verifies a real ${algorithm} key-binding signature`, async () => {
      const fixture = await createTokenFixture({
        evtAlgorithm: algorithm,
        holderAlgorithm: algorithm,
      });
      assert.equal(fixture.issuerPublicJwk.alg, algorithm);
      const expected = await createExpectedValuesToken(fixture.token, fixture);
      assert.equal(expected.token.evt.header.alg, algorithm);
      assert.equal(expected.token.kb.header.alg, algorithm);

      const result = await preflightKeyBinding({ token: expected });

      assert.equal(result.ok, true);
    });
  }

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

  void it("rejects an invalid KB signature", async () => {
    const fixture = await createTokenFixture();
    const unrelatedHolder = await generateKeyPair("Ed25519");
    const rebuilt = await fixture.rebuildToken({
      kbSigningKey: unrelatedHolder.privateKey,
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "KB_SIGNATURE_INVALID",
      "KB-JWT signature is invalid",
    );
  });

  void it("rejects an exact presentation that cannot be reparsed", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.token = "not-a-token";

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "could not be parsed safely",
    );
  });

  void it("rejects reconstructed expected values that differ from the presentation", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.email = "other@example.com";

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "does not preserve expected-value validation",
    );
  });

  void it("rejects staged claims that differ from the exact presentation", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.evt.claims.cnf.jwk.x = "AA";

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "does not match its exact presentation",
    );
  });

  void it("contains hostile nested claims during expected-value comparison", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      evtPayload: {
        ...fixture.evtPayload,
        example_extension: { value: "signed" },
      },
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);
    const hostileExtension = new Proxy(
      { value: "signed" },
      {
        getOwnPropertyDescriptor() {
          throw new Error("hostile extension");
        },
      },
    );
    Object.assign(expected.token.evt.claims, {
      example_extension: hostileExtension,
    });

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "could not be compared safely",
    );
    assert.equal(result.ok, false);
    assert.equal(result.error.cause, "hostile extension");
  });

  void it("rejects a private holder JWK at the public boundary", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.evt.claims.cnf.jwk["d"] = "cHJpdmF0ZQ";

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "expected-values-validated token",
    );
  });

  void it("rejects a mutated KB payload with its original signature", async () => {
    const fixture = await createTokenFixture();
    const tamperedKb = replaceCompactPart(
      fixture.kb,
      1,
      encodeJson({
        aud: fixture.audience,
        nonce: fixture.nonce,
        iat: fixture.kbIssuedAt,
        sd_hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    );
    const expected = await createExpectedValuesToken(
      withKb(fixture, tamperedKb),
      fixture,
    );

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "KB_SIGNATURE_INVALID",
      "KB-JWT signature is invalid",
    );
    assert.equal(result.ok, false);
    assert.notEqual(result.error.cause, undefined);
  });

  void it("rejects malformed cryptographic holder key material", async () => {
    const fixture = await createTokenFixture();
    const malformedHolder: PublicJwk = {
      ...fixture.holderPublicJwk,
      x: "AA",
    };
    const rebuilt = await fixture.rebuildToken({
      evtPayload: {
        ...fixture.evtPayload,
        cnf: { jwk: malformedHolder },
      },
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "KB_SIGNATURE_INVALID",
      "invalid cryptographic key material",
    );
    assert.equal(result.ok, false);
    assert.notEqual(result.error.cause, undefined);
  });

  void it("rejects an unsupported holder key type for the KB algorithm", async () => {
    const fixture = await createTokenFixture();
    const unsupportedHolder: PublicJwk = {
      ...fixture.holderPublicJwk,
      crv: "X25519",
    };
    const rebuilt = await fixture.rebuildToken({
      evtPayload: {
        ...fixture.evtPayload,
        cnf: { jwk: unsupportedHolder },
      },
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(result, "KB_SIGNATURE_INVALID");
  });

  void it("accepts missing and matching optional holder verification policy", async () => {
    for (const policy of [
      {},
      { alg: "EdDSA", use: "sig", key_ops: ["verify"] },
    ] satisfies readonly Record<string, unknown>[]) {
      const fixture = await createTokenFixture();
      const rebuilt = await fixture.rebuildToken({
        evtPayload: {
          ...fixture.evtPayload,
          cnf: { jwk: { ...fixture.holderPublicJwk, ...policy } },
        },
      });
      const expected = await createExpectedValuesToken(rebuilt.token, fixture);

      const result = await preflightKeyBinding({ token: expected });

      assert.equal(result.ok, true);
    }
  });

  void it("rejects mismatched optional holder verification policy", async () => {
    for (const policy of [
      { alg: "ES256" },
      { use: "enc" },
      { key_ops: ["sign"] },
    ] satisfies readonly Record<string, unknown>[]) {
      const fixture = await createTokenFixture();
      const rebuilt = await fixture.rebuildToken({
        evtPayload: {
          ...fixture.evtPayload,
          cnf: { jwk: { ...fixture.holderPublicJwk, ...policy } },
        },
      });
      const expected = await createExpectedValuesToken(rebuilt.token, fixture);

      const result = await preflightKeyBinding({ token: expected });

      assertVerificationError(result, "KB_SIGNATURE_INVALID", "not compatible");
    }
  });

  void it("rejects an unsecured KB algorithm at the public boundary", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.kb.header.alg = "none";

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "expected-values-validated token",
    );
  });

  for (const algorithm of ["ES256", "ExampleUnsupported"] as const) {
    void it(`rejects the ${algorithm} KB algorithm with an Ed25519 holder key`, async () => {
      const fixture = await createTokenFixture();
      const incompatibleKb = replaceCompactPart(
        fixture.kb,
        0,
        encodeJson({ alg: algorithm, typ: "kb+jwt" }),
      );
      const expected = await createExpectedValuesToken(
        withKb(fixture, incompatibleKb),
        fixture,
      );

      const result = await preflightKeyBinding({ token: expected });

      assertVerificationError(result, "KB_SIGNATURE_INVALID", "not compatible");
    });
  }

  for (const [method, message] of [
    ["createHash", "could not be hashed safely"],
    ["timingSafeEqual", "could not be compared safely"],
  ] as const) {
    void it(`rejects the presentation when ${method} throws`, async (t) => {
      const fixture = await createTokenFixture();
      const token = await createExpectedValuesToken(fixture.token, fixture);
      const failure = t.mock.method(crypto, method, () => {
        throw new Error("crypto operation unavailable");
      });
      syncBuiltinESMExports();
      try {
        const result = await preflightKeyBinding({ token });
        assertVerificationError(result, "SD_HASH_MISMATCH", message);
      } finally {
        failure.mock.restore();
        syncBuiltinESMExports();
      }
    });
  }

  void it("rejects an sd_hash for another presentation", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: "different-presentation~",
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(result, "SD_HASH_MISMATCH", "does not match");
  });

  void it("rejects a correctly signed sd_hash with the wrong byte length", async () => {
    const fixture = await createTokenFixture();
    const expectedHash = createHash("sha256")
      .update(fixture.presentation)
      .digest("base64url");
    const wrongHash = "A".repeat(expectedHash.length - 1);
    const rebuilt = await fixture.rebuildToken({
      kbPayload: {
        aud: fixture.audience,
        nonce: fixture.nonce,
        iat: fixture.kbIssuedAt,
        sd_hash: wrongHash,
      },
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(result, "SD_HASH_MISMATCH", "does not match");
    assert.equal(result.ok, false);
    assert.equal(result.error.cause, undefined);
  });

  void it("rejects a correctly signed sd_hash with the wrong bytes", async () => {
    const fixture = await createTokenFixture();
    const expectedHash = createHash("sha256")
      .update(fixture.presentation)
      .digest("base64url");
    const wrongHash = (expectedHash.startsWith("A") ? "B" : "A").repeat(
      expectedHash.length,
    );
    const rebuilt = await fixture.rebuildToken({
      kbPayload: {
        aud: fixture.audience,
        nonce: fixture.nonce,
        iat: fixture.kbIssuedAt,
        sd_hash: wrongHash,
      },
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(result, "SD_HASH_MISMATCH", "does not match");
    assert.equal(result.ok, false);
    assert.equal(result.error.cause, undefined);
  });

  void it("includes the trailing tilde in the presentation hash", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: fixture.presentation.slice(0, -1),
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(result, "SD_HASH_MISMATCH", "does not match");
  });

  void it("includes every presented disclosure in the presentation hash", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: `${fixture.evt}~`,
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(result, "SD_HASH_MISMATCH", "does not match");
  });

  void it("rejects an invalid signature even when sd_hash is valid", async () => {
    const fixture = await createTokenFixture();
    const signature = fixture.kb.split(".")[2];
    if (signature === undefined) assert.fail("KB signature is missing.");
    const invalidKb = replaceCompactPart(
      fixture.kb,
      2,
      mutateSignature(signature),
    );
    const expected = await createExpectedValuesToken(
      withKb(fixture, invalidKb),
      fixture,
    );

    const result = await preflightKeyBinding({ token: expected });

    assertVerificationError(
      result,
      "KB_SIGNATURE_INVALID",
      "KB-JWT signature is invalid",
    );
  });

  for (const issuer of [
    "http://accounts.example.com",
    "https://accounts.example.com/path",
    "https://accounts.example.com:8443",
    "accounts.example.com/path",
    "https://accounts.\texample.com",
    "https://accounts.\rexample.com",
    "https://accounts.\nexample.com",
    "https://127.0.0.1",
    "https://127.1",
    "https://2130706433",
    "https://0x7f000001",
    "https://0x08080808",
    "localhost",
    "auth.localhost",
    "printer.local",
    "router.home.arpa",
    "intranet",
  ]) {
    void it(`rejects the issuer ${issuer} before network access`, async () => {
      const fixture = await createTokenFixture({ issuer });
      const expected = await createExpectedValuesToken(fixture.token, fixture);

      const result = await preflightKeyBinding({ token: expected });

      assertVerificationError(result, "INVALID_INPUT", "claimed EVT issuer");
    });
  }

  void it("rejects malformed and hostile public input without throwing", async () => {
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("hostile getter");
        },
      },
    );

    for (const input of [
      undefined,
      null,
      "token",
      {},
      { token: {} },
      hostile,
    ]) {
      const result = await preflightKeyBinding(input);
      assertVerificationError(result, "INVALID_INPUT");
    }
  });

  void it("reports a hostile public input getter", async () => {
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("hostile getter");
        },
      },
    );

    const result = await preflightKeyBinding(hostile);

    assertVerificationError(
      result,
      "INVALID_INPUT",
      "input could not be read safely",
    );
    assert.equal(result.ok, false);
    assert.notEqual(result.error.cause, undefined);
  });
});

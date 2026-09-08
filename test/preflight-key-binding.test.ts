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

    assertPreflightError(result, "KB_SIGNATURE_INVALID");
  });

  void it("rejects staged claims that do not match the exact compact token", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.evt.claims.cnf.jwk.x = "AA";

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "INVALID_INPUT");
  });

  void it("rejects a private holder JWK at the public boundary", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.evt.claims.cnf.jwk["d"] = "cHJpdmF0ZQ";

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "INVALID_INPUT");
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

    assertPreflightError(result, "KB_SIGNATURE_INVALID");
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

    assertPreflightError(result, "KB_SIGNATURE_INVALID");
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

    assertPreflightError(result, "KB_SIGNATURE_INVALID");
  });

  void it("rejects an unsecured KB algorithm at the public boundary", async () => {
    const fixture = await createTokenFixture();
    const expected = await createExpectedValuesToken(fixture.token, fixture);
    expected.token.kb.header.alg = "none";

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "INVALID_INPUT");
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

      assertPreflightError(result, "KB_SIGNATURE_INVALID");
    });
  }

  void it("rejects an sd_hash for another presentation", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: "different-presentation~",
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "SD_HASH_MISMATCH");
  });

  void it("includes the trailing tilde in the presentation hash", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: fixture.presentation.slice(0, -1),
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "SD_HASH_MISMATCH");
  });

  void it("includes every presented disclosure in the presentation hash", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: `${fixture.evt}~`,
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "SD_HASH_MISMATCH");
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

    assertPreflightError(result, "KB_SIGNATURE_INVALID");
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

      assertPreflightError(result, "INVALID_INPUT");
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
      assertPreflightError(result, "INVALID_INPUT");
    }
  });
});

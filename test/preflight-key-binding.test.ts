import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generateKeyPair } from "jose";
import { parseToken } from "../src/parse-token.js";
import { preflightKeyBinding } from "../src/preflight-key-binding.js";
import type { Result, VerificationErrorCode } from "../src/result.js";
import type { ExpectedValuesValidatedToken } from "../src/schemas.js";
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

  void it("rejects an sd_hash for another presentation", async () => {
    const fixture = await createTokenFixture();
    const rebuilt = await fixture.rebuildToken({
      sdHashPresentation: "different-presentation~",
    });
    const expected = await createExpectedValuesToken(rebuilt.token, fixture);

    const result = await preflightKeyBinding({ token: expected });

    assertPreflightError(result, "SD_HASH_MISMATCH");
  });

  for (const issuer of ["https://accounts.example.com/path", "localhost"]) {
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

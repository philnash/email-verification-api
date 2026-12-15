import assert from "node:assert/strict";
import { it } from "node:test";
import fc from "fast-check";
import { parseToken, verifyEmailToken } from "../src/index.js";
import { propertyParameters } from "./helpers/property-testing.js";
import { dnsLabel, jsonValue } from "./helpers/property-arbitraries.js";
import { assertVerificationError } from "./helpers/assert-result.js";
import { withinWatchdog } from "./helpers/bounded-deferred.js";
import { createTokenFixture } from "./helpers/token-fixture.js";
import {
  metadataUrl,
  jwksUrl,
  validInput,
} from "./helpers/verification-fixture.js";

// Keep this bounded async property in its own file so a failure closes the TAP
// stream even if a mutant leaves unrelated verification operations pending.
void it("verifies generated claims and rejects a different nonce before network access", async () => {
  await fc.assert(
    fc.asyncProperty(
      dnsLabel,
      dnsLabel,
      jsonValue,
      fc.boolean(),
      fc.boolean(),
      async (localPart, nonce, extension, discloseEmail, includeEvtKid) => {
        const original = await createTokenFixture({
          email: `${localPart}@example.com`,
          nonce,
          discloseEmail,
          includeEvtKid,
        });
        const fixture = {
          ...original,
          ...(await original.rebuildToken({
            evtPayload: {
              ...original.evtPayload,
              example_extension: extension,
            },
          })),
        };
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
        assert.equal(
          JSON.stringify(result.value.claims["example_extension"]),
          JSON.stringify(extension),
        );
        assert.deepEqual(dnsCalls, ["_email-verification.example.com"]);
        assert.deepEqual(fetchCalls, [metadataUrl, jwksUrl]);
        const replay = validInput(fixture, { nonce: `${nonce}-different` });
        const failure = await withinWatchdog(
          verifyEmailToken(replay.input),
          1_000,
        );
        assertVerificationError(failure, {
          stage: "expected-values",
          code: "NONCE_MISMATCH",
          cause: "absent",
        });
        assert.match(failure.error.message, /nonce/i);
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
        ["user", "example-nonce", null, false, true],
        ["user", "example-nonce", null, false, false],
        ["user", "example-nonce", null, true, true],
        ["user", "example-nonce", null, true, false],
      ],
    },
  );
});

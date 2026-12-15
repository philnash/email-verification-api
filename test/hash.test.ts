import assert from "node:assert/strict";
import { it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { utf16Text } from "./helpers/property-arbitraries.js";
import { hashFunction } from "../src/hash.js";
import { createHash } from "node:crypto";

void it("hashes generated UTF-16 text and bytes consistently across SHA aliases", async () => {
  await fc.assert(
    fc.asyncProperty(
      utf16Text,
      fc.uint8Array({ maxLength: 256 }),
      fc.constantFrom(256, 384, 512),
      async (text, bytes, bits) => {
        const algorithm = `sha${String(bits)}`;
        const alias = `SHA--${String(bits)}`;
        const expected = createHash(algorithm)
          .update(new TextEncoder().encode(text))
          .digest();
        assert.deepEqual(
          Buffer.from(await hashFunction(text, alias)),
          expected,
        );
        assert.deepEqual(
          Buffer.from(
            await hashFunction(
              new TextEncoder().encode(text).buffer,
              algorithm,
            ),
          ),
          expected,
        );
        assert.deepEqual(
          Buffer.from(await hashFunction(bytes.buffer, alias)),
          createHash(algorithm).update(bytes).digest(),
        );
      },
    ),
    propertyParameters,
  );
});

void it("hashes string and byte inputs to fixed SHA-256 digests", async () => {
  const expected =
    "c4c28bf7febd9493a89bb72fc3f8ee43b749c85c493ecf7ccc87f06d7d2b48d4";

  assert.equal(
    Buffer.from(await hashFunction("email-verification", "sha-256")).toString(
      "hex",
    ),
    expected,
  );
  assert.equal(
    Buffer.from(
      await hashFunction(
        new TextEncoder().encode("email-verification").buffer,
        "SHA-256",
      ),
    ).toString("hex"),
    expected,
  );
});

void it("normalizes hyphenated SHA algorithm names", async () => {
  assert.equal(
    Buffer.from(await hashFunction("email-verification", "sha-512")).toString(
      "hex",
    ),
    "7f9a90ad252833444f68f2c65e82da17c299b6e59aaa9686bf089265978afb93d5837a85e4bd79077f0072f71de02149b5a5ec0bc4dafdbd5038d26d46d058aa",
  );
  assert.equal(
    Buffer.from(await hashFunction("email-verification", "SHA--256")).toString(
      "hex",
    ),
    "c4c28bf7febd9493a89bb72fc3f8ee43b749c85c493ecf7ccc87f06d7d2b48d4",
  );
});

void it("hashes Unicode strings and UTF-8 byte inputs to fixed SHA-256 digests", async () => {
  const cases: readonly (readonly [string, string])[] = [
    [
      "caf\u00e9",
      "850f7dc43910ff890f8879c0ed26fe697c93a067ad93a7d50f466a7028a9bf4e",
    ],
    [
      "\ud83d\ude00",
      "f0443a342c5ef54783a111b51ba56c938e474c32324d90c3a60c9c8e3a37e2d9",
    ],
    [
      "\ud800",
      "83d544ccc223c057d2bf80d3f2a32982c32c3c0db8e2674820da5064783fb097",
    ],
    [
      "\udc00",
      "83d544ccc223c057d2bf80d3f2a32982c32c3c0db8e2674820da5064783fb097",
    ],
  ];

  for (const [value, expected] of cases) {
    const utf8Bytes = new TextEncoder().encode(value);

    assert.equal(
      Buffer.from(await hashFunction(value, "sha-256")).toString("hex"),
      expected,
    );
    assert.equal(
      Buffer.from(await hashFunction(utf8Bytes.buffer, "sha-256")).toString(
        "hex",
      ),
      expected,
    );
  }
});

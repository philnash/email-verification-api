import assert from "node:assert/strict";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { jsonValue, publicJwk } from "./helpers/property-arbitraries.js";
import { isAlgorithmCompatibleJwk, toJoseJwk } from "../src/jwk.js";
import { PublicJwkSchema, type PublicJwk } from "../src/schemas.js";

void it("projects generated public keys without extensions or input mutation", () => {
  fc.assert(
    fc.property(
      publicJwk,
      jsonValue,
      fc.boolean(),
      (material, extension, withPolicy) => {
        const policy = withPolicy
          ? {
              kid: "generated-key",
              use: "sig",
              key_ops: ["verify"],
              ext: false,
            }
          : {};
        const input = PublicJwkSchema.parse({
          ...material,
          ...policy,
          example_extension: extension,
        });
        const before = structuredClone(input);
        assert.deepEqual(toJoseJwk(input), { ...material, ...policy });
        assert.deepEqual(input, before);
      },
    ),
    propertyParameters,
  );
});

const rsa = PublicJwkSchema.parse({ kty: "RSA", n: "AQ", e: "AQAB" });
const p256 = PublicJwkSchema.parse({
  kty: "EC",
  crv: "P-256",
  x: "AQ",
  y: "Ag",
});
const p384 = PublicJwkSchema.parse({ ...p256, crv: "P-384" });
const p521 = PublicJwkSchema.parse({ ...p256, crv: "P-521" });
const ed25519 = PublicJwkSchema.parse({
  kty: "OKP",
  crv: "Ed25519",
  x: "AQ",
});
const x25519 = PublicJwkSchema.parse({ ...ed25519, crv: "X25519" });
const rsaWithP256Curve = PublicJwkSchema.parse({ ...rsa, crv: "P-256" });
const rsaWithP384Curve = PublicJwkSchema.parse({ ...rsa, crv: "P-384" });
const rsaWithP521Curve = PublicJwkSchema.parse({ ...rsa, crv: "P-521" });
const ecWithEd25519Curve = PublicJwkSchema.parse({ ...p256, crv: "Ed25519" });

const compatible = [
  ["RS256", rsa],
  ["RS384", rsa],
  ["RS512", rsa],
  ["PS256", rsa],
  ["PS384", rsa],
  ["PS512", rsa],
  ["ES256", p256],
  ["ES384", p384],
  ["ES512", p521],
  ["EdDSA", ed25519],
  ["Ed25519", ed25519],
] as const;

void describe("isAlgorithmCompatibleJwk", () => {
  void it("accepts exactly the supported algorithm and key-family combinations", () => {
    const algorithms = [
      ...compatible.map(([algorithm]) => algorithm),
      "HS256",
      "ExampleUnsupported",
    ];
    const keys = [rsa, p256, p384, p521, ed25519, x25519];

    for (const algorithm of algorithms) {
      for (const jwk of keys) {
        const expected = compatible.some(
          ([compatibleAlgorithm, compatibleJwk]) =>
            compatibleAlgorithm === algorithm && compatibleJwk === jwk,
        );

        assert.equal(
          isAlgorithmCompatibleJwk(jwk, algorithm),
          expected,
          `${algorithm} with ${jwk.kty}${"crv" in jwk ? `/${String(jwk.crv)}` : ""}`,
        );
      }
    }
  });

  void it("rejects schema-valid extension curves on the wrong key family", () => {
    const mismatched = [
      ["ES256", rsaWithP256Curve],
      ["ES384", rsaWithP384Curve],
      ["ES512", rsaWithP521Curve],
      ["EdDSA", ecWithEd25519Curve],
      ["Ed25519", ecWithEd25519Curve],
    ] as const;

    for (const [algorithm, jwk] of mismatched) {
      assert.equal(
        isAlgorithmCompatibleJwk(jwk, algorithm),
        false,
        `${algorithm} with extension-bearing ${jwk.kty} JWK`,
      );
    }
  });
});

void describe("toJoseJwk", () => {
  void it("projects RSA coordinates and defined common properties", () => {
    const input = PublicJwkSchema.parse({
      ...rsa,
      alg: "RS256",
      kid: "rsa-key",
      use: "sig",
      key_ops: ["verify"],
      ext: true,
      x5c: ["AQ"],
      x5t: "AQ",
      "x5t#S256": "Ag",
      x5u: "https://keys.example.com/certificate",
      example_extension: "omitted",
    });
    const before = structuredClone(input);

    const result = toJoseJwk(input);

    assert.deepEqual(result, {
      kty: "RSA",
      alg: "RS256",
      kid: "rsa-key",
      use: "sig",
      key_ops: ["verify"],
      ext: true,
      e: "AQAB",
      n: "AQ",
    });
    assert.deepEqual(input, before);
  });

  void it("projects EC coordinates and omits undefined properties", () => {
    const input: PublicJwk = {
      ...p256,
      alg: undefined,
      kid: undefined,
      use: undefined,
      key_ops: undefined,
      ext: undefined,
    };
    const before = structuredClone(input);

    const result = toJoseJwk(input);

    assert.deepEqual(result, {
      kty: "EC",
      crv: "P-256",
      x: "AQ",
      y: "Ag",
    });
    assert.deepEqual(input, before);
  });

  void it("projects OKP coordinates without mutating the input", () => {
    const input: PublicJwk = {
      ...ed25519,
      kid: "holder-key",
      ext: false,
    };
    const before = structuredClone(input);

    const result = toJoseJwk(input);

    assert.deepEqual(result, {
      kty: "OKP",
      kid: "holder-key",
      ext: false,
      crv: "Ed25519",
      x: "AQ",
    });
    assert.deepEqual(input, before);
  });
});

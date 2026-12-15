import fc from "fast-check";

export const utf16Text = fc
  .array(fc.integer({ min: 0, max: 65_535 }), { maxLength: 120 })
  .map((units) => String.fromCharCode(...units));

export const dnsLabel = fc
  .array(fc.integer({ min: 97, max: 122 }), { minLength: 1, maxLength: 20 })
  .map((codes) => String.fromCharCode(...codes));

export const jsonValue = fc.jsonValue({ maxDepth: 3 });

// Schema-valid material for structural tests, not cryptographic signing keys.
const coordinate = fc
  .uint8Array({ minLength: 1, maxLength: 64 })
  .map((bytes) => Buffer.from(bytes).toString("base64url"));

export const publicJwk = fc.oneof(
  fc.record({ kty: fc.constant("RSA" as const), n: coordinate, e: coordinate }),
  fc.record({
    kty: fc.constant("EC" as const),
    crv: fc.constantFrom("P-256", "P-384", "P-521"),
    x: coordinate,
    y: coordinate,
  }),
  fc.record({
    kty: fc.constant("OKP" as const),
    crv: fc.constantFrom("Ed25519", "X25519"),
    x: coordinate,
  }),
);

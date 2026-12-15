import assert from "node:assert/strict";
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { jsonValue, publicJwk } from "./helpers/property-arbitraries.js";
import {
  DnsVerifiedTokenSchema,
  DisclosureTupleSchema,
  EvtClaimsSchema,
  EvtHeaderSchema,
  EvtRawClaimsSchema,
  ExpectedValuesInputSchema,
  ExpectedValuesValidatedTokenSchema,
  ExternalRequestTimeoutsSchema,
  IssuerVerifiedTokenSchema,
  IssuerMetadataSchema,
  JsonWebKeySetSchema,
  KbClaimsSchema,
  KbHeaderSchema,
  KeyBindingPreflightTokenSchema,
  ParsedTokenSchema,
  PublicJwkSchema,
  ResolvedAddressesSchema,
  ResolvedAddressSchema,
  ResolveHostSchema,
  VerifyEmailTokenInputSchema,
  VerifiedEmailSchema,
} from "../src/index.js";
import { normalizeDefaultLookupAddresses } from "../src/schemas.js";

void it("preserves generated JWK extensions but rejects private parameters regardless of value", () => {
  fc.assert(
    fc.property(
      publicJwk,
      jsonValue,
      fc.constantFrom("d", "dp", "dq", "k", "oth", "p", "priv", "q", "qi"),
      (material, extension, privateParameter) => {
        const valid = { ...material, example_extension: extension };
        assert.deepEqual(PublicJwkSchema.parse(valid), valid);
        const invalid = PublicJwkSchema.safeParse({
          ...valid,
          [privateParameter]: extension,
        });
        assert.equal(invalid.success, false);
        assert.ok(
          invalid.error.issues.some(
            (issue) => issue.path[0] === privateParameter,
          ),
        );
      },
    ),
    propertyParameters,
  );
});

const publicOkpJwk = {
  kty: "OKP",
  crv: "Ed25519",
  x: "cHVibGljLWtleQ",
} as const;

const evtClaims = {
  iss: "https://issuer.example.com",
  iat: 1_800_000_000,
  cnf: { jwk: publicOkpJwk },
  email: "user@example.com",
  email_verified: true,
} as const;

const parsedToken = {
  token: "evt~kb",
  evt: {
    compact: "evt",
    header: { alg: "EdDSA", typ: "evt+jwt" },
    rawClaims: evtClaims,
    claims: evtClaims,
    signature: "c2ln",
  },
  kb: {
    compact: "kb",
    header: { alg: "EdDSA", typ: "kb+jwt" },
    claims: {
      aud: "https://rp.example.com",
      nonce: "nonce",
      iat: 1_800_000_000,
      sd_hash: "c2RfaGFzaA",
    },
    signature: "c2ln",
  },
  disclosures: [],
  presentation: "evt~",
} as const;

const expectedValuesValidatedToken = {
  token: parsedToken,
  email: "user@example.com",
  audience: "https://rp.example.com",
  maxTokenAgeSeconds: 300,
  clockToleranceSeconds: 60,
  nowEpochSeconds: 1_800_000_000,
} as const;

const keyBindingPreflightToken = {
  token: expectedValuesValidatedToken,
  issuer: "https://issuer.example.com",
} as const;

const dnsVerifiedToken = {
  token: keyBindingPreflightToken,
  issuer: "https://issuer.example.com",
} as const;

const issuerMetadata = {
  issuer: "https://issuer.example.com",
  issuance_endpoint: "https://issuer.example.com/issue",
  jwks_uri: "https://issuer.example.com/keys",
  signing_alg_values_supported: ["EdDSA"],
} as const;

function validVerifyInput() {
  return {
    token: "token",
    nonce: "nonce",
    email: "user@example.com",
    audience: "https://rp.example.com",
  };
}

void describe("runtime schemas", () => {
  void it("accepts both documented disclosure tuple shapes and rejects missing tuple values", () => {
    assert.deepEqual(DisclosureTupleSchema.parse(["salt", "value"]), [
      "salt",
      "value",
    ]);
    assert.deepEqual(
      DisclosureTupleSchema.parse(["salt", "email", "user@example.com"]),
      ["salt", "email", "user@example.com"],
    );
    assert.equal(DisclosureTupleSchema.safeParse(["salt"]).success, false);
  });

  void it("requires the public material for each supported JWK type", () => {
    assert.equal(
      PublicJwkSchema.safeParse({ kty: "RSA", e: "AQAB", n: "bW9kdWx1cw" })
        .success,
      true,
    );
    assert.equal(
      PublicJwkSchema.safeParse({
        kty: "EC",
        crv: "P-256",
        x: "eA",
        y: "eQ",
      }).success,
      true,
    );
    assert.equal(PublicJwkSchema.safeParse(publicOkpJwk).success, true);

    for (const incompleteJwk of [
      { kty: "RSA", e: "AQAB" },
      { kty: "EC", crv: "P-256", x: "eA" },
      { kty: "OKP", crv: "Ed25519" },
      { kty: "oct", k: "c2VjcmV0" },
    ]) {
      assert.equal(PublicJwkSchema.safeParse(incompleteJwk).success, false);
    }
  });

  void it("preserves supported public JWK extensions", () => {
    const parsed = PublicJwkSchema.parse({
      ...publicOkpJwk,
      alg: "EdDSA",
      kid: "key-1",
      use: "sig",
      key_ops: ["verify"],
      ext: true,
      x5c: ["certificate"],
      x5t: "dGh1bWI",
      "x5t#S256": "c2hhLTI1Ng",
      x5u: "https://issuer.example.com/cert.pem",
      custom_extension: "retained",
    });

    assert.equal(parsed.alg, "EdDSA");
    assert.equal(parsed["x5t#S256"], "c2hhLTI1Ng");
    assert.equal(parsed["custom_extension"], "retained");
  });

  void it("rejects malformed registered public JWK extensions", () => {
    for (const malformedExtension of [
      { alg: "" },
      { kid: "" },
      { use: "" },
      { key_ops: [""] },
      { ext: "true" },
      { x5c: [""] },
      { x5t: "" },
      { "x5t#S256": "" },
      { x5u: "not a URL" },
    ]) {
      assert.equal(
        PublicJwkSchema.safeParse({ ...publicOkpJwk, ...malformedExtension })
          .success,
        false,
      );
    }
  });

  void it("rejects every private JWK parameter with a field-specific issue", () => {
    for (const privateParameter of [
      "d",
      "dp",
      "dq",
      "k",
      "oth",
      "p",
      "priv",
      "q",
      "qi",
    ]) {
      const result = PublicJwkSchema.safeParse({
        ...publicOkpJwk,
        [privateParameter]: "private-material",
      });

      assert.equal(result.success, false);
      const issue = result.error.issues[0];
      assert.ok(issue);
      assert.equal(issue.code, "custom");
      assert.deepEqual(issue.path, [privateParameter]);
      assert.match(
        issue.message,
        new RegExp(`private parameter ${privateParameter}\\.$`),
      );
    }
  });

  void it("enforces protocol header algorithms while retaining extension claims", () => {
    const evtHeader = EvtHeaderSchema.parse({
      alg: "EdDSA",
      typ: "evt+jwt",
      extension: "retained",
    });
    assert.equal(evtHeader["extension"], "retained");
    assert.equal(
      EvtHeaderSchema.safeParse({ alg: "none", typ: "evt+jwt" }).success,
      false,
    );
    assert.equal(
      KbHeaderSchema.safeParse({ alg: "", typ: "kb+jwt" }).success,
      false,
    );
    assert.equal(
      KbHeaderSchema.safeParse({ alg: "none", typ: "kb+jwt" }).success,
      false,
    );
  });

  void it("parses KB claims through the public barrel and rejects claim-boundary violations", () => {
    const claims = {
      aud: "https://rp.example.com",
      nonce: "nonce",
      iat: 1_800_000_000,
      sd_hash: "c2RfaGFzaA",
    };
    assert.deepEqual(KbClaimsSchema.parse(claims), claims);

    for (const invalidClaims of [
      { ...claims, aud: "not a URL" },
      { ...claims, nonce: "" },
      { ...claims, iat: 1.5 },
      { ...claims, sd_hash: "" },
    ]) {
      assert.equal(KbClaimsSchema.safeParse(invalidClaims).success, false);
    }
  });

  void it("preserves raw URL strings so later stages can reject whitespace and controls", () => {
    const rawUrls = [
      "https://rp.example\t.com",
      "https://rp.example\n.com",
      "https://rp.example\r.com",
      " https://rp.example.com",
      "https://rp.example.com ",
    ];

    for (const url of rawUrls) {
      assert.equal(
        KbClaimsSchema.parse({
          aud: url,
          nonce: "nonce",
          iat: 1_800_000_000,
          sd_hash: "c2RfaGFzaA",
        }).aud,
        url,
      );
      const metadata = IssuerMetadataSchema.parse({
        ...issuerMetadata,
        issuance_endpoint: url,
        jwks_uri: url,
      });
      assert.equal(metadata.issuance_endpoint, url);
      assert.equal(metadata.jwks_uri, url);
      assert.equal(
        PublicJwkSchema.parse({ ...publicOkpJwk, x5u: url }).x5u,
        url,
      );
    }
  });

  void it("keeps raw EVT extensions while requiring its standard claim boundary", () => {
    const rawClaims = EvtRawClaimsSchema.parse({
      ...evtClaims,
      _sd: ["ZGlzY2xvc3VyZQ"],
      _sd_alg: "sha-256",
      extension: { source: "issuer" },
    });
    assert.deepEqual(rawClaims["extension"], { source: "issuer" });

    for (const invalidClaims of [
      { ...evtClaims, iss: "" },
      { ...evtClaims, iat: 1.5 },
      { ...evtClaims, email_verified: "true" },
      { ...evtClaims, cnf: {} },
    ]) {
      assert.equal(EvtRawClaimsSchema.safeParse(invalidClaims).success, false);
    }
  });

  void it("keeps validated EVT extensions and requires an email", () => {
    const claims = EvtClaimsSchema.parse({
      ...evtClaims,
      issuer_extension: "retained",
    });
    assert.equal(claims["issuer_extension"], "retained");
    assert.equal(
      EvtClaimsSchema.safeParse({ ...evtClaims, email: "" }).success,
      false,
    );
  });

  void it("normalizes absent expected-value defaults and preserves explicit values", () => {
    const defaults = ExpectedValuesInputSchema.parse({
      token: parsedToken,
      email: "user@example.com",
      nonce: "nonce",
      audience: "https://rp.example.com",
    });
    const now = () => 1_800_000_000_000;
    const explicit = ExpectedValuesInputSchema.parse({
      token: parsedToken,
      email: "user@example.com",
      nonce: "nonce",
      audience: "https://rp.example.com",
      maxTokenAgeSeconds: 0,
      clockToleranceSeconds: 0,
      now,
    });

    assert.equal(defaults.maxTokenAgeSeconds, 300);
    assert.equal(defaults.clockToleranceSeconds, 60);
    assert.equal(typeof defaults.now, "function");
    assert.equal(typeof defaults.now(), "number");
    assert.equal(explicit.maxTokenAgeSeconds, 0);
    assert.equal(explicit.clockToleranceSeconds, 0);
    assert.equal(explicit.now, now);
    assert.equal(
      ExpectedValuesInputSchema.safeParse({
        token: parsedToken,
        email: "user@example.com",
        nonce: "nonce",
        audience: "https://rp.example.com",
        now: 1_800_000_000_000,
      }).success,
      false,
    );
  });

  void it("parses public token and verification-stage wrappers through the barrel", () => {
    const parsedTokenResult = ParsedTokenSchema.parse({
      ...parsedToken,
      untrusted_wrapper_extension: "stripped",
    });
    assert.deepEqual(parsedTokenResult, parsedToken);
    assert.equal(
      ParsedTokenSchema.safeParse({ ...parsedToken, kb: undefined }).success,
      false,
    );

    const validatedResult = ExpectedValuesValidatedTokenSchema.parse(
      expectedValuesValidatedToken,
    );
    assert.deepEqual(validatedResult, expectedValuesValidatedToken);
    assert.equal(
      ExpectedValuesValidatedTokenSchema.safeParse({
        ...expectedValuesValidatedToken,
        nowEpochSeconds: -1,
      }).success,
      false,
    );

    const preflightResult = KeyBindingPreflightTokenSchema.parse(
      keyBindingPreflightToken,
    );
    assert.deepEqual(preflightResult, keyBindingPreflightToken);
    assert.equal(
      KeyBindingPreflightTokenSchema.safeParse({
        ...keyBindingPreflightToken,
        issuer: "",
      }).success,
      false,
    );

    const dnsResult = DnsVerifiedTokenSchema.parse(dnsVerifiedToken);
    assert.deepEqual(dnsResult, dnsVerifiedToken);
    assert.equal(
      DnsVerifiedTokenSchema.safeParse({
        ...dnsVerifiedToken,
        token: { ...keyBindingPreflightToken, issuer: "" },
      }).success,
      false,
    );

    const issuerResult = IssuerVerifiedTokenSchema.parse({
      token: dnsVerifiedToken,
      metadata: issuerMetadata,
    });
    assert.deepEqual(issuerResult, {
      token: dnsVerifiedToken,
      metadata: issuerMetadata,
    });
    assert.equal(
      IssuerVerifiedTokenSchema.safeParse({ token: dnsVerifiedToken }).success,
      false,
    );
  });

  void it("accepts only valid resolver addresses at the documented list limits", () => {
    const address = { address: "8.8.8.8", family: 4 } as const;
    assert.deepEqual(
      ResolvedAddressSchema.parse({ ...address, ignored: "stripped" }),
      address,
    );
    assert.equal(
      ResolvedAddressSchema.safeParse({ address: "", family: 4 }).success,
      false,
    );
    assert.equal(
      ResolvedAddressSchema.safeParse({ address: "8.8.8.8", family: 5 })
        .success,
      false,
    );
    assert.equal(ResolvedAddressesSchema.safeParse([address]).success, true);
    assert.equal(
      ResolvedAddressesSchema.safeParse(
        Array.from({ length: 20 }, () => address),
      ).success,
      true,
    );
    assert.equal(ResolvedAddressesSchema.safeParse([]).success, false);
    assert.equal(
      ResolvedAddressesSchema.safeParse(
        Array.from({ length: 21 }, () => address),
      ).success,
      false,
    );
  });

  void it("requests all addresses in resolver order from the default lookup", async (t) => {
    const addresses = [
      { address: "2001:4860:4860::8888", family: 6 },
      { address: "8.8.8.8", family: 4 },
    ];
    const lookup = t.mock.method(dns, "lookup", () =>
      Promise.resolve(addresses),
    );
    // The library uses the named ESM export of the built-in module.
    syncBuiltinESMExports();
    try {
      const { resolveHost } =
        VerifyEmailTokenInputSchema.parse(validVerifyInput());
      assert.deepEqual(await resolveHost("example.test"), addresses);
      assert.deepEqual(
        lookup.mock.calls.map((call) => call.arguments),
        [["example.test", { all: true, order: "verbatim" }]],
      );
    } finally {
      lookup.mock.restore();
      syncBuiltinESMExports();
    }
  });

  void it("contains malformed and hostile default DNS records without applying request limits", () => {
    const duplicateAddresses = [
      { address: "8.8.8.8", family: 4 },
      { address: "8.8.8.8", family: 4 },
    ] as const;
    const excessiveAddresses = Array.from({ length: 21 }, () => ({
      address: "8.8.8.8",
      family: 4,
    }));
    const hostile = new Proxy([], {
      get() {
        throw new Error("hostile lookup output");
      },
    });

    assert.deepEqual(
      normalizeDefaultLookupAddresses(duplicateAddresses),
      duplicateAddresses,
    );
    assert.equal(
      normalizeDefaultLookupAddresses(excessiveAddresses).length,
      21,
    );
    assert.deepEqual(
      normalizeDefaultLookupAddresses([{ address: "8.8.8.8", family: "IPv4" }]),
      [],
    );
    assert.deepEqual(normalizeDefaultLookupAddresses(hostile), []);
  });

  void it("validates public host resolver callbacks through the barrel", () => {
    const resolveHost = () =>
      Promise.resolve([{ address: "8.8.8.8", family: 4 }] as const);
    assert.equal(ResolveHostSchema.parse(resolveHost), resolveHost);
    assert.equal(ResolveHostSchema.safeParse({}).success, false);
  });

  void it("enforces nullable positive integer external request timeouts", () => {
    const allTimeouts = {
      resolveTxtMs: 1,
      resolveHostMs: null,
      metadataFetchMs: 2,
      jwksFetchMs: 3,
    };
    assert.deepEqual(
      ExternalRequestTimeoutsSchema.parse(allTimeouts),
      allTimeouts,
    );

    for (const invalidTimeout of [0, -1, 1.5, "100"]) {
      assert.equal(
        ExternalRequestTimeoutsSchema.safeParse({
          resolveTxtMs: invalidTimeout,
        }).success,
        false,
      );
    }
  });

  void it("defaults and validates caller dependencies, cancellation, and timeouts", () => {
    const defaults = VerifyEmailTokenInputSchema.parse(validVerifyInput());
    const controller = new AbortController();
    const fetch = (() =>
      Promise.resolve(new Response())) as typeof globalThis.fetch;
    const resolveTxt = () => Promise.resolve([["v=EVP1"]]);
    const resolveHost = () =>
      Promise.resolve([{ address: "8.8.8.8", family: 4 }] as const);
    const explicit = VerifyEmailTokenInputSchema.parse({
      ...validVerifyInput(),
      maxTokenAgeSeconds: 0,
      clockToleranceSeconds: 0,
      fetch,
      resolveTxt,
      resolveHost,
      signal: controller.signal,
      timeoutMs: 1,
      timeouts: {
        resolveTxtMs: 2,
        resolveHostMs: null,
        metadataFetchMs: 3,
        jwksFetchMs: 4,
      },
    });
    const partialTimeouts = VerifyEmailTokenInputSchema.parse({
      ...validVerifyInput(),
      timeouts: { metadataFetchMs: 5 },
    });

    assert.equal(typeof defaults.fetch, "function");
    assert.equal(typeof defaults.resolveTxt, "function");
    assert.equal(typeof defaults.resolveHost, "function");
    assert.equal(defaults.timeoutMs, null);
    assert.deepEqual(defaults.timeouts, {
      resolveTxtMs: null,
      resolveHostMs: null,
      metadataFetchMs: null,
      jwksFetchMs: null,
    });
    assert.equal(explicit.fetch, fetch);
    assert.equal(explicit.resolveTxt, resolveTxt);
    assert.equal(explicit.resolveHost, resolveHost);
    assert.equal(explicit.signal, controller.signal);
    assert.equal(explicit.timeoutMs, 1);
    assert.deepEqual(explicit.timeouts, {
      resolveTxtMs: 2,
      resolveHostMs: null,
      metadataFetchMs: 3,
      jwksFetchMs: 4,
    });
    assert.deepEqual(partialTimeouts.timeouts, {
      resolveTxtMs: null,
      resolveHostMs: null,
      metadataFetchMs: 5,
      jwksFetchMs: null,
    });

    for (const invalidInput of [
      { ...validVerifyInput(), fetch: {} },
      { ...validVerifyInput(), resolveTxt: {} },
      { ...validVerifyInput(), resolveHost: {} },
      { ...validVerifyInput(), signal: {} },
      { ...validVerifyInput(), timeoutMs: 0 },
    ]) {
      assert.equal(
        VerifyEmailTokenInputSchema.safeParse(invalidInput).success,
        false,
      );
    }
  });

  void it("enforces issuer metadata algorithms and parses bounded public JWK sets", () => {
    const defaultMetadata = IssuerMetadataSchema.parse({
      ...issuerMetadata,
      signing_alg_values_supported: undefined,
    });
    assert.deepEqual(defaultMetadata.signing_alg_values_supported, ["EdDSA"]);
    for (const algorithms of [[], ["none"]]) {
      assert.equal(
        IssuerMetadataSchema.safeParse({
          ...issuerMetadata,
          signing_alg_values_supported: algorithms,
        }).success,
        false,
      );
    }

    assert.deepEqual(JsonWebKeySetSchema.parse({ keys: [publicOkpJwk] }), {
      keys: [publicOkpJwk],
    });
    assert.equal(
      JsonWebKeySetSchema.safeParse({
        keys: Array.from({ length: 20 }, () => publicOkpJwk),
      }).success,
      true,
    );
    assert.equal(JsonWebKeySetSchema.safeParse({ keys: [] }).success, false);
    assert.equal(
      JsonWebKeySetSchema.safeParse({
        keys: Array.from({ length: 21 }, () => publicOkpJwk),
      }).success,
      false,
    );
  });

  void it("requires the nested verified-email shape", () => {
    const verifiedEmail = {
      email: "user@example.com",
      issuer: "https://issuer.example.com",
      audience: "https://rp.example.com",
      issuedAt: { evt: 1_800_000_000, keyBinding: 1_800_000_001 },
      claims: evtClaims,
    };
    assert.deepEqual(VerifiedEmailSchema.parse(verifiedEmail), verifiedEmail);
    assert.equal(
      VerifiedEmailSchema.safeParse({
        email: "user@example.com",
        issuer: "https://issuer.example.com",
        audience: "https://rp.example.com",
        issuedAt: { evt: 1_800_000_000 },
        claims: evtClaims,
      }).success,
      false,
    );
  });
});

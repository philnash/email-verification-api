import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { Disclosure } from "@sd-jwt/core";
import { parseToken } from "../src/parse-token.js";
import { createTokenFixture } from "./helpers/token-fixture.js";

type JsonObject = Record<string, unknown>;

void describe("parseToken", () => {
  void it("parses a direct email EVT+KB token", async () => {
    const fixture = await createTokenFixture();
    const result = await parseToken(fixture.token);

    assert.equal(result.ok, true);
    assert.equal(result.value.evt.claims.email, "user@example.com");
    assert.deepEqual(result.value.disclosures, []);
    assert.equal(result.value.presentation, fixture.presentation);
  });

  void it("resolves a selectively disclosed email", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const result = await parseToken(fixture.token);

    assert.equal(result.ok, true);
    assert.equal(result.value.evt.claims.email, "user@example.com");
    assert.deepEqual(result.value.disclosures, [
      fixture.presentation.split("~")[1],
    ]);
    assert.equal(result.value.presentation, fixture.presentation);
  });

  void it("parses an EVT without kid", async () => {
    const fixture = await createTokenFixture({ includeEvtKid: false });

    const result = await parseToken(fixture.token);

    assert.equal(result.ok, true);
    assert.equal(result.value.evt.header.kid, undefined);
  });

  void it("reports invalid input before compact presentation parsing", async () => {
    for (const input of [{ token: "not-a-string" }, ""]) {
      assertParseError(await parseToken(input), "TOKEN_MALFORMED", {
        message: "The token must be a non-empty string.",
        cause: "present",
      });
    }
  });

  void it("reports compact presentation errors before JWT decoding", async () => {
    const fixture = await createTokenFixture();
    const cases: readonly { token: string; message: string }[] = [
      {
        token: fixture.evt,
        message: "The token must include a KB-JWT.",
      },
      {
        token: `${fixture.evt}~`,
        message: "The token must include a KB-JWT.",
      },
      {
        token: `${fixture.evt}~~${fixture.kb}`,
        message: "The token contains an empty disclosure.",
      },
      {
        token: mutateEvt(fixture, (jwt) => replacePart(jwt, 0, "%")),
        message: "The EVT and KB-JWT must be compact JWTs.",
      },
      {
        token: mutateKb(fixture, (jwt) => replacePart(jwt, 2, "%")),
        message: "The EVT and KB-JWT must be compact JWTs.",
      },
      {
        token: mutateEvt(fixture, (jwt) => `${jwt}.ZXh0cmE`),
        message: "The EVT and KB-JWT must be compact JWTs.",
      },
      {
        token: mutateKb(fixture, (jwt) => `${jwt}.ZXh0cmE`),
        message: "The EVT and KB-JWT must be compact JWTs.",
      },
    ];

    for (const testCase of cases) {
      assertParseError(await parseToken(testCase.token), "TOKEN_MALFORMED", {
        message: testCase.message,
        cause: "absent",
      });
    }
  });

  void it("distinguishes JWT decoding from reconstructed-claim rejection", async () => {
    const directFixture = await createTokenFixture();
    const invalidJwt = mutateEvt(directFixture, (jwt) =>
      replacePart(jwt, 1, Buffer.from("not json").toString("base64url")),
    );
    assertParseError(await parseToken(invalidJwt), "TOKEN_MALFORMED", {
      message: "The token is malformed.",
      cause: "present",
    });

    const selectiveFixture = await createTokenFixture({ discloseEmail: true });
    const missingDisclosure = `${selectiveFixture.evt}~${selectiveFixture.kb}`;
    assertParseError(await parseToken(missingDisclosure), "TOKEN_MALFORMED", {
      message:
        "The token claims do not match the Email Verification token schema.",
      cause: "present",
    });
  });

  void it("uses sha-256 when a selectively disclosed token omits _sd_alg", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const token = mutateEvtJson(fixture, "payload", (payload) => {
      delete payload["_sd_alg"];
    });

    const result = await parseToken(token);

    assert.equal(result.ok, true);
    assert.equal(result.value.evt.claims.email, fixture.email);
    assert.equal(
      result.value.presentation,
      token.slice(0, token.lastIndexOf("~") + 1),
    );
  });

  void it("rejects duplicate supplied disclosures after unpacking", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const disclosure = fixture.presentation.split("~")[1];
    if (disclosure === undefined) {
      throw new TypeError("Expected a disclosed email fixture");
    }

    const result = await parseToken(
      `${fixture.evt}~${disclosure}~${disclosure}~${fixture.kb}`,
    );

    assertParseError(result, "DISCLOSURE_INVALID", {
      message: "The token contains a duplicate disclosure.",
      cause: "present",
    });
  });

  void it("accepts two distinct referenced disclosures", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const emailDisclosure = fixture.presentation.split("~")[1];
    if (emailDisclosure === undefined) {
      throw new TypeError("Expected a disclosed email fixture");
    }
    const extraDisclosure = new Disclosure([
      "extra-salt",
      "given_name",
      "Extra",
    ]).encode();
    const extraDigest = createHash("sha256")
      .update(extraDisclosure)
      .digest("base64url");
    const tokenWithDigest = mutateEvtJson(fixture, "payload", (payload) => {
      const existingDigest: unknown = Array.isArray(payload["_sd"])
        ? payload["_sd"][0]
        : undefined;
      if (typeof existingDigest !== "string") {
        throw new TypeError("Expected an email disclosure digest");
      }
      payload["_sd"] = [existingDigest, extraDigest];
    });
    const token = tokenWithDigest.replace(
      `~${fixture.kb}`,
      `~${extraDisclosure}~${fixture.kb}`,
    );

    const result = await parseToken(token);

    assert.equal(result.ok, true);
    assert.equal(result.value.evt.claims.email, fixture.email);
    assert.equal(result.value.evt.claims["given_name"], "Extra");
    assert.deepEqual(result.value.disclosures, [
      emailDisclosure,
      extraDisclosure,
    ]);
    assert.equal(
      result.value.presentation,
      token.slice(0, token.lastIndexOf("~") + 1),
    );
  });

  void it("rejects an extra unreferenced encoded disclosure", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const disclosure = fixture.presentation.split("~")[1];
    if (disclosure === undefined) {
      throw new TypeError("Expected a disclosed email fixture");
    }
    const extraDisclosure = new Disclosure([
      "extra-salt",
      "given_name",
      "Extra",
    ]).encode();

    const result = await parseToken(
      `${fixture.evt}~${disclosure}~${extraDisclosure}~${fixture.kb}`,
    );

    assertParseError(result, "DISCLOSURE_INVALID", {
      message: "Unreferenced disclosure(s) detected in SD-JWT",
      cause: "present",
    });
  });

  void it("rejects a direct claim that conflicts with a disclosure", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const token = mutateEvtJson(fixture, "payload", (payload) => {
      payload["email"] = "other@example.com";
    });

    const result = await parseToken(token);

    assertParseError(result, "DISCLOSURE_INVALID", {
      message:
        'Disclosed claim name "email" conflicts with existing payload key',
      cause: "present",
    });
  });

  void it("reports unsupported disclosure hash algorithms", async () => {
    const fixture = await createTokenFixture({ discloseEmail: true });
    const token = mutateEvtJson(fixture, "payload", (payload) => {
      payload["_sd_alg"] = "unsupported";
    });

    assertParseError(await parseToken(token), "DISCLOSURE_INVALID", {
      message: "Invalid _sd_alg: unsupported",
      cause: "present",
    });
  });

  const malformedCases: readonly {
    name: string;
    token: () => Promise<unknown>;
  }[] = [
    {
      name: "rejects a non-string input",
      token: () => Promise.resolve({ token: "not-a-string" }),
    },
    { name: "rejects an empty token", token: () => Promise.resolve("") },
    {
      name: "rejects a JWT without an SD-JWT separator",
      token: async () => (await createTokenFixture()).evt,
    },
    {
      name: "rejects a token without a KB-JWT",
      token: async () => `${(await createTokenFixture()).evt}~`,
    },
    {
      name: "rejects an extra empty disclosure segment",
      token: async () => {
        const fixture = await createTokenFixture();
        return `${fixture.evt}~~${fixture.kb}`;
      },
    },
    {
      name: "rejects invalid base64url in an EVT header",
      token: async () =>
        mutateEvt(await tokenFixture(), (jwt) => replacePart(jwt, 0, "%")),
    },
    {
      name: "rejects invalid JSON in an EVT payload",
      token: async () =>
        mutateEvt(await tokenFixture(), (jwt) =>
          replacePart(jwt, 1, Buffer.from("not json").toString("base64url")),
        ),
    },
    {
      name: "rejects an EVT with the wrong compact segment count",
      token: async () =>
        mutateEvt(await tokenFixture(), (jwt) => `${jwt}.extra`),
    },
    {
      name: "rejects a missing EVT typ",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "header", (header) => {
          delete header["typ"];
        }),
    },
    {
      name: "rejects a wrong EVT typ",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "header", (header) => {
          header["typ"] = "JWT";
        }),
    },
    {
      name: "rejects an empty EVT alg",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "header", (header) => {
          header["alg"] = "";
        }),
    },
    {
      name: "rejects an unsecured EVT algorithm",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "header", (header) => {
          header["alg"] = "none";
        }),
    },
    {
      name: "rejects an empty EVT kid",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "header", (header) => {
          header["kid"] = "";
        }),
    },
    {
      name: "rejects a non-string EVT kid",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "header", (header) => {
          header["kid"] = 123;
        }),
    },
    ...["iss", "iat", "cnf", "email", "email_verified"].map((claim) => ({
      name: `rejects a missing EVT ${claim} claim`,
      token: async () =>
        mutateEvtJson(await tokenFixture(), "payload", (payload) => {
          Reflect.deleteProperty(payload, claim);
        }),
    })),
    {
      name: "rejects an invalid email claim",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "payload", (payload) => {
          payload["email"] = "not-an-email";
        }),
    },
    {
      name: "rejects a noninteger EVT iat",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "payload", (payload) => {
          payload["iat"] = 1.5;
        }),
    },
    {
      name: "rejects a nonboolean email_verified claim",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "payload", (payload) => {
          payload["email_verified"] = "true";
        }),
    },
    {
      name: "rejects an invalid holder JWK",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "payload", (payload) => {
          payload["cnf"] = { jwk: { kty: "OKP", crv: "Ed25519" } };
        }),
    },
    {
      name: "rejects a private holder JWK",
      token: async () =>
        mutateEvtJson(await tokenFixture(), "payload", (payload) => {
          const cnf = readObject(payload["cnf"]);
          const jwk = readObject(cnf["jwk"]);
          jwk["d"] = "cHJpdmF0ZQ";
          cnf["jwk"] = jwk;
          payload["cnf"] = cnf;
        }),
    },
    {
      name: "rejects a missing KB typ",
      token: async () =>
        mutateKbJson(await tokenFixture(), "header", (header) => {
          delete header["typ"];
        }),
    },
    {
      name: "rejects an empty KB alg",
      token: async () =>
        mutateKbJson(await tokenFixture(), "header", (header) => {
          header["alg"] = "";
        }),
    },
    ...["aud", "nonce", "iat", "sd_hash"].map((claim) => ({
      name: `rejects a missing KB ${claim} claim`,
      token: async () =>
        mutateKbJson(await tokenFixture(), "payload", (payload) => {
          Reflect.deleteProperty(payload, claim);
        }),
    })),
    {
      name: "rejects an invalid KB audience",
      token: async () =>
        mutateKbJson(await tokenFixture(), "payload", (payload) => {
          payload["aud"] = "not a URL";
        }),
    },
    {
      name: "rejects an empty KB nonce",
      token: async () =>
        mutateKbJson(await tokenFixture(), "payload", (payload) => {
          payload["nonce"] = "";
        }),
    },
    {
      name: "rejects invalid base64url in sd_hash",
      token: async () =>
        mutateKbJson(await tokenFixture(), "payload", (payload) => {
          payload["sd_hash"] = "%";
        }),
    },
  ];

  for (const malformedCase of malformedCases) {
    void it(malformedCase.name, async () => {
      const result = await parseToken(await malformedCase.token());
      assertParseError(result, "TOKEN_MALFORMED");
    });
  }

  const disclosureCases: readonly {
    name: string;
    token: () => Promise<string>;
  }[] = [
    {
      name: "rejects a malformed disclosure",
      token: async () => {
        const fixture = await createTokenFixture();
        return `${fixture.evt}~not-a-disclosure~${fixture.kb}`;
      },
    },
    {
      name: "rejects a disclosure with a non-string salt",
      token: async () =>
        replaceEmailDisclosure(await tokenFixture({ discloseEmail: true }), [
          123,
          "email",
          "user@example.com",
        ]),
    },
    {
      name: "rejects a disclosure with a non-string claim name",
      token: async () =>
        replaceEmailDisclosure(await tokenFixture({ discloseEmail: true }), [
          "salt",
          ["email"],
          "user@example.com",
        ]),
    },
    {
      name: "rejects an unsupported disclosure hash algorithm",
      token: async () =>
        mutateEvtJson(
          await tokenFixture({ discloseEmail: true }),
          "payload",
          (payload) => {
            payload["_sd_alg"] = "unsupported";
          },
        ),
    },
    {
      name: "rejects an unmatched disclosure",
      token: async () =>
        mutateEvtJson(
          await tokenFixture({ discloseEmail: true }),
          "payload",
          (payload) => {
            payload["_sd"] = ["dW5tYXRjaGVk"];
          },
        ),
    },
    {
      name: "rejects a duplicate disclosure digest",
      token: async () =>
        mutateEvtJson(
          await tokenFixture({ discloseEmail: true }),
          "payload",
          (payload) => {
            const digests = Array.isArray(payload["_sd"]) ? payload["_sd"] : [];
            payload["_sd"] = [digests[0], digests[0]];
          },
        ),
    },
    {
      name: "rejects a direct and disclosed email conflict",
      token: async () =>
        mutateEvtJson(
          await tokenFixture({ discloseEmail: true }),
          "payload",
          (payload) => {
            payload["email"] = "other@example.com";
          },
        ),
    },
  ];

  for (const disclosureCase of disclosureCases) {
    void it(disclosureCase.name, async () => {
      const result = await parseToken(await disclosureCase.token());
      assertParseError(result, "DISCLOSURE_INVALID");
    });
  }
});

async function tokenFixture(options?: { discloseEmail?: boolean }) {
  return createTokenFixture(options);
}

function assertParseError(
  result: Awaited<ReturnType<typeof parseToken>>,
  code: "TOKEN_MALFORMED" | "DISCLOSURE_INVALID",
  expected?: {
    message: string;
    cause: "present" | "absent";
  },
) {
  assert.equal(result.ok, false);
  assert.equal(result.error.stage, "parse");
  assert.equal(result.error.code, code);
  if (expected !== undefined) {
    assert.equal(result.error.message, expected.message);
    assert.equal("cause" in result.error, expected.cause === "present");
  }
}

function mutateEvt(
  fixture: Awaited<ReturnType<typeof createTokenFixture>>,
  mutate: (jwt: string) => string,
) {
  return fixture.token.replace(fixture.evt, mutate(fixture.evt));
}

function mutateKb(
  fixture: Awaited<ReturnType<typeof createTokenFixture>>,
  mutate: (jwt: string) => string,
) {
  return fixture.token.replace(fixture.kb, mutate(fixture.kb));
}

function mutateEvtJson(
  fixture: Awaited<ReturnType<typeof createTokenFixture>>,
  part: "header" | "payload",
  mutate: (value: JsonObject) => void,
) {
  return mutateEvt(fixture, (jwt) => mutateJwtJson(jwt, part, mutate));
}

function mutateKbJson(
  fixture: Awaited<ReturnType<typeof createTokenFixture>>,
  part: "header" | "payload",
  mutate: (value: JsonObject) => void,
) {
  return mutateKb(fixture, (jwt) => mutateJwtJson(jwt, part, mutate));
}

function mutateJwtJson(
  jwt: string,
  part: "header" | "payload",
  mutate: (value: JsonObject) => void,
) {
  const index = part === "header" ? 0 : 1;
  const encoded = jwt.split(".")[index] ?? "";
  const value: unknown = JSON.parse(
    Buffer.from(encoded, "base64url").toString("utf8"),
  );
  const object = readObject(value);
  mutate(object);
  return replacePart(
    jwt,
    index,
    Buffer.from(JSON.stringify(object)).toString("base64url"),
  );
}

function replaceEmailDisclosure(
  fixture: Awaited<ReturnType<typeof createTokenFixture>>,
  disclosureTuple: unknown[],
) {
  const originalDisclosure = fixture.presentation.split("~")[1];
  if (originalDisclosure === undefined) {
    throw new TypeError("Expected a disclosed email fixture");
  }
  const encodedDisclosure = Buffer.from(
    JSON.stringify(disclosureTuple),
  ).toString("base64url");
  const digest = createHash("sha256")
    .update(encodedDisclosure)
    .digest("base64url");
  const tokenWithDigest = mutateEvtJson(fixture, "payload", (payload) => {
    payload["_sd"] = [digest];
  });
  return tokenWithDigest.replace(originalDisclosure, encodedDisclosure);
}

function replacePart(jwt: string, index: number, replacement: string) {
  const parts = jwt.split(".");
  parts[index] = replacement;
  return parts.join(".");
}

function readObject(value: unknown): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new TypeError("Expected a JSON object");
  }
  return Object.fromEntries(Object.entries(value));
}

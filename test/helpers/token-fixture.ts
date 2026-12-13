import { createHash } from "node:crypto";
import { Disclosure, uint8ArrayToBase64Url } from "@sd-jwt/core";
import {
  CompactSign,
  exportJWK,
  generateKeyPair,
  type CompactJWSHeaderParameters,
} from "jose";
import { PublicJwkSchema } from "../../src/schemas.js";

const encoder = new TextEncoder();
type SigningKey = Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];

export type SigningAlgorithm =
  | "RS256"
  | "RS384"
  | "RS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "ES256"
  | "ES384"
  | "ES512"
  | "EdDSA"
  | "Ed25519";

type KeyPair = Awaited<ReturnType<typeof generateKeyPair>>;
const rsaKeyPairs = new Map<string, Promise<KeyPair>>();

export interface TokenFixtureOptions {
  email?: string;
  issuer?: string;
  audience?: string;
  nonce?: string;
  evtIssuedAt?: number;
  kbIssuedAt?: number;
  discloseEmail?: boolean;
  includeEvtKid?: boolean;
  emailVerified?: boolean;
  evtAlgorithm?: SigningAlgorithm;
  holderAlgorithm?: SigningAlgorithm;
}

export interface RebuildTokenOptions {
  evtCompact?: string;
  evtPayload?: Record<string, unknown>;
  evtHeader?: CompactJWSHeaderParameters;
  kbPayload?: Record<string, unknown>;
  kbHeader?: CompactJWSHeaderParameters;
  kbSigningKey?: SigningKey;
  sdHashPresentation?: string;
}

export async function createTokenFixture(options: TokenFixtureOptions = {}) {
  const email = options.email ?? "user@example.com";
  const issuer = options.issuer ?? "https://accounts.example.com";
  const audience = options.audience ?? "https://rp.example.com";
  const nonce = options.nonce ?? "example-nonce";
  const evtIssuedAt = options.evtIssuedAt ?? 1_800_000_000;
  const kbIssuedAt = options.kbIssuedAt ?? evtIssuedAt;
  const evtAlgorithm = options.evtAlgorithm ?? "EdDSA";
  const holderAlgorithm = options.holderAlgorithm ?? "EdDSA";
  const issuerKeys = await getKeyPair(evtAlgorithm, "issuer");
  const holderKeys = await getKeyPair(holderAlgorithm, "holder");
  const issuerPublicJwk = PublicJwkSchema.parse({
    ...(await exportJWK(issuerKeys.publicKey)),
    kid: "issuer-key",
    alg: evtAlgorithm,
  });
  const holderPublicJwk = PublicJwkSchema.parse(
    await exportJWK(holderKeys.publicKey),
  );

  const payload: Record<string, unknown> = {
    iss: issuer,
    iat: evtIssuedAt,
    cnf: { jwk: holderPublicJwk },
    email_verified: options.emailVerified ?? true,
  };
  const disclosures: string[] = [];

  if (options.discloseEmail) {
    const disclosure = new Disclosure(["example-salt", "email", email]);
    const digest = createHash("sha256")
      .update(disclosure.encode())
      .digest("base64url");
    payload["_sd_alg"] = "sha-256";
    payload["_sd"] = [digest];
    disclosures.push(disclosure.encode());
  } else {
    payload["email"] = email;
  }

  const defaultEvtHeader: CompactJWSHeaderParameters = {
    alg: evtAlgorithm,
    ...(options.includeEvtKid === false ? {} : { kid: "issuer-key" }),
    typ: "evt+jwt",
  };

  const rebuildToken = async (rebuildOptions: RebuildTokenOptions = {}) => {
    const evt =
      rebuildOptions.evtCompact ??
      (await signCompact(
        rebuildOptions.evtPayload ?? payload,
        rebuildOptions.evtHeader ?? defaultEvtHeader,
        issuerKeys.privateKey,
      ));
    const encodedDisclosures = disclosures.map((value) => `${value}~`).join("");
    const presentation = `${evt}~${encodedDisclosures}`;
    const sdHash = uint8ArrayToBase64Url(
      createHash("sha256")
        .update(rebuildOptions.sdHashPresentation ?? presentation)
        .digest(),
    );
    const kb = await signCompact(
      rebuildOptions.kbPayload ?? {
        aud: audience,
        nonce,
        iat: kbIssuedAt,
        sd_hash: sdHash,
      },
      rebuildOptions.kbHeader ?? { alg: holderAlgorithm, typ: "kb+jwt" },
      rebuildOptions.kbSigningKey ?? holderKeys.privateKey,
    );

    return {
      token: `${presentation}${kb}`,
      evt,
      kb,
      presentation,
    };
  };

  const compactToken = await rebuildToken();

  return {
    ...compactToken,
    email,
    issuer,
    audience,
    nonce,
    evtIssuedAt,
    kbIssuedAt,
    issuerPublicJwk,
    holderPublicJwk,
    evtPayload: payload,
    rebuildToken,
  };
}

function getKeyPair(
  algorithm: SigningAlgorithm,
  role: "issuer" | "holder",
): Promise<KeyPair> {
  const joseAlgorithm = algorithm === "EdDSA" ? "Ed25519" : algorithm;
  const isRsa = algorithm.startsWith("RS") || algorithm.startsWith("PS");
  if (!isRsa) return generateKeyPair(joseAlgorithm, { extractable: true });

  const cacheKey = `${role}:${algorithm}`;
  let keyPair = rsaKeyPairs.get(cacheKey);
  if (keyPair === undefined) {
    keyPair = generateKeyPair(joseAlgorithm, { extractable: true });
    rsaKeyPairs.set(cacheKey, keyPair);
  }
  return keyPair;
}

async function signCompact(
  payload: Record<string, unknown>,
  header: CompactJWSHeaderParameters,
  key: SigningKey,
) {
  return new CompactSign(encoder.encode(JSON.stringify(payload)))
    .setProtectedHeader(header)
    .sign(key);
}

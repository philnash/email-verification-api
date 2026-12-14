import type { JWK } from "jose";
import type { PublicJwk } from "./schemas.js";

export function isAlgorithmCompatibleJwk(
  jwk: PublicJwk,
  algorithm: string,
): boolean {
  switch (algorithm) {
    case "RS256":
    case "RS384":
    case "RS512":
    case "PS256":
    case "PS384":
    case "PS512":
      return jwk.kty === "RSA";
    case "ES256":
      return jwk.kty === "EC" && jwk.crv === "P-256";
    case "ES384":
      return jwk.kty === "EC" && jwk.crv === "P-384";
    case "ES512":
      return jwk.kty === "EC" && jwk.crv === "P-521";
    case "EdDSA":
    case "Ed25519":
      return jwk.kty === "OKP" && jwk.crv === "Ed25519";
    default:
      return false;
  }
}

export function toJoseJwk(jwk: PublicJwk): JWK {
  const common: JWK = {
    kty: jwk.kty,
    ...(jwk.alg === undefined ? {} : { alg: jwk.alg }),
    ...(jwk.kid === undefined ? {} : { kid: jwk.kid }),
    ...(jwk.use === undefined ? {} : { use: jwk.use }),
    ...(jwk.key_ops === undefined ? {} : { key_ops: jwk.key_ops }),
    ...(jwk.ext === undefined ? {} : { ext: jwk.ext }),
  };

  switch (jwk.kty) {
    case "RSA":
      return { ...common, e: jwk.e, n: jwk.n };
    case "EC":
      return { ...common, crv: jwk.crv, x: jwk.x, y: jwk.y };
    case "OKP":
      return { ...common, crv: jwk.crv, x: jwk.x };
  }
}

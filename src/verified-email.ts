import type { IssuerVerifiedToken, VerifiedEmail } from "./schemas.js";

export function verifiedEmailFromIssuerToken(
  token: IssuerVerifiedToken,
): VerifiedEmail {
  const preflight = token.token.token;
  const parsed = preflight.token.token;
  return {
    email: parsed.evt.claims.email,
    issuer: token.token.issuer,
    audience: preflight.token.audience,
    issuedAt: {
      evt: parsed.evt.claims.iat,
      keyBinding: parsed.kb.claims.iat,
    },
    claims: parsed.evt.claims,
  };
}

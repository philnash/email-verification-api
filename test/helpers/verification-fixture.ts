import type { createTokenFixture } from "./token-fixture.js";
import { createFetchFixture } from "./network-fixture.js";

const nowEpochSeconds = 1_800_000_000;
export const metadataUrl =
  "https://accounts.example.com/.well-known/email-verification";
export const jwksUrl =
  "https://keys.accounts.example.com/email-verification/jwks";

export function publicResolveHost(): Promise<
  readonly { address: string; family: 4 | 6 }[]
> {
  return Promise.resolve([{ address: "8.8.8.8", family: 4 }]);
}

type TokenFixture = Awaited<ReturnType<typeof createTokenFixture>>;

export function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });
}

export function metadata(overrides: Record<string, unknown> = {}) {
  return {
    issuer: "https://accounts.example.com",
    issuance_endpoint: "https://accounts.example.com/email-verification/issue",
    jwks_uri: jwksUrl,
    signing_alg_values_supported: ["EdDSA"],
    ...overrides,
  };
}

export function validRoutes(fixture: TokenFixture) {
  return {
    [metadataUrl]: () => jsonResponse(metadata()),
    [jwksUrl]: () => jsonResponse({ keys: [fixture.issuerPublicJwk] }),
  };
}

export function validInput(
  fixture: TokenFixture,
  overrides: Record<string, unknown> = {},
) {
  const network = createFetchFixture(validRoutes(fixture));
  const dnsCalls: string[] = [];
  const hostCalls: string[] = [];
  return {
    input: {
      token: fixture.token,
      nonce: fixture.nonce,
      email: fixture.email,
      audience: fixture.audience,
      now: () => nowEpochSeconds * 1_000,
      resolveTxt: (hostname: string) => {
        dnsCalls.push(hostname);
        return Promise.resolve([["iss=accounts.example.com"]]);
      },
      resolveHost: (hostname: string) => {
        hostCalls.push(hostname);
        return publicResolveHost();
      },
      fetch: network.fetch,
      ...overrides,
    },
    dnsCalls,
    hostCalls,
    fetchCalls: network.calls,
  };
}

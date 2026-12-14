export function createResolveTxtFixture(records: string[][]) {
  const calls: string[] = [];

  return {
    calls,
    resolveTxt: (target: string): Promise<string[][]> => {
      calls.push(target);
      return Promise.resolve(records);
    },
  };
}

type ResponseFetchRoute =
  | Response
  | ((
      input: string | URL | Request,
      init?: RequestInit,
    ) => Response | Promise<Response>);

interface FetchFixture<T> {
  calls: string[];
  inits: (RequestInit | undefined)[];
  signals: (AbortSignal | null | undefined)[];
  fetch: (input: string | URL | Request, init?: RequestInit) => Promise<T>;
}

type UnknownFetchRoute = (
  input: string | URL | Request,
  init?: RequestInit,
) => unknown;

function isFetchRoute(value: unknown): value is UnknownFetchRoute {
  return typeof value === "function";
}

export function createFetchFixture(
  routes: Readonly<Record<string, ResponseFetchRoute>>,
): FetchFixture<Response>;
export function createFetchFixture(
  routes: Readonly<Record<string, unknown>>,
): FetchFixture<unknown>;
export function createFetchFixture(
  routes: Readonly<Record<string, unknown>>,
): FetchFixture<unknown> {
  const calls: string[] = [];
  const inits: (RequestInit | undefined)[] = [];
  const signals: (AbortSignal | null | undefined)[] = [];

  return {
    calls,
    inits,
    signals,
    fetch: async (
      input: string | URL | Request,
      init?: RequestInit,
    ): Promise<unknown> => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.href
            : input.url;
      calls.push(url);
      inits.push(init);
      signals.push(init?.signal);
      const route = routes[url];
      if (route === undefined) {
        return new Response("not found", { status: 404 });
      }
      return isFetchRoute(route) ? await route(input, init) : route;
    },
  };
}

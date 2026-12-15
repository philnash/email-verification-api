import assert from "node:assert/strict";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { dnsLabel } from "./helpers/property-arbitraries.js";
import { parseToken } from "../src/parse-token.js";
import type { KeyBindingPreflightToken } from "../src/schemas.js";
import { preflightKeyBinding } from "../src/preflight-key-binding.js";
import { validateExpectedValues } from "../src/validate-expected-values.js";
import {
  canonicalIssuer,
  verifyDnsDelegation,
} from "../src/verify-dns-delegation.js";
import { assertVerificationError } from "./helpers/assert-result.js";
import {
  boundedDeferred,
  withinFixtureWatchdogs,
} from "./helpers/bounded-deferred.js";
import { createResolveTxtFixture } from "./helpers/network-fixture.js";
import {
  createTokenFixture,
  type TokenFixtureOptions,
} from "./helpers/token-fixture.js";

const nowEpochSeconds = 1_800_000_000;

void it("joins generated TXT partitions while keeping separate records ambiguous", async () => {
  const preflight = await createPreflightToken();
  await fc.assert(
    fc.asyncProperty(
      dnsLabel,
      fc.array(fc.nat({ max: 100 }), { maxLength: 20 }),
      async (label, cuts) => {
        const hostname = `${label}.example.com`;
        const fixture = await createPreflightToken({
          issuer: `https://${hostname}`,
        });
        const content = `iss=${hostname}`;
        const boundaries = [
          0,
          ...cuts
            .map((cut) => cut % (content.length + 1))
            .sort((a, b) => a - b),
          content.length,
        ];
        const chunks = boundaries
          .slice(1)
          .map((end, index) => content.slice(boundaries[index], end));
        const resolver = createResolveTxtFixture([chunks]);
        const result = await verifyDnsDelegation({
          token: fixture,
          resolveTxt: resolver.resolveTxt,
        });
        assert.equal(result.ok, true);
        assert.equal(result.value.issuer, hostname);
        assert.deepEqual(result.value.token, fixture);
        assert.deepEqual(resolver.calls, ["_email-verification.example.com"]);
        const ambiguous = await verifyDnsDelegation({
          token: preflight,
          resolveTxt: createResolveTxtFixture([chunks, chunks]).resolveTxt,
        });
        assertDnsError(ambiguous, "DNS_DELEGATION_AMBIGUOUS", "absent");
      },
    ),
    { ...propertyParameters, numRuns: 100, examples: [["accounts", [13]]] },
  );
});

async function createPreflightToken(
  options: TokenFixtureOptions = {},
): Promise<KeyBindingPreflightToken> {
  const fixture = await createTokenFixture(options);
  const parsed = await parseToken(fixture.token);
  assert.equal(parsed.ok, true);

  const validated = validateExpectedValues({
    token: parsed.value,
    email: fixture.email,
    nonce: fixture.nonce,
    audience: fixture.audience,
    now: () => nowEpochSeconds * 1_000,
  });
  assert.equal(validated.ok, true);
  const preflight = await preflightKeyBinding({ token: validated.value });
  assert.equal(preflight.ok, true);
  return preflight.value;
}

function assertDnsError(
  result: Parameters<typeof assertVerificationError>[0],
  code: Parameters<typeof assertVerificationError>[1]["code"],
  cause?: "present" | "absent",
  context?: string,
): void {
  assertVerificationError(
    result,
    {
      stage: "dns",
      code,
      ...(cause === undefined ? {} : { cause }),
    },
    context,
  );
}

void describe("verifyDnsDelegation", () => {
  void it("accepts hostname and strict HTTPS issuer forms", async () => {
    const cases = [
      {
        claimedIssuer: "accounts.example.com",
        delegatedIssuer: "https://accounts.example.com/",
      },
      {
        claimedIssuer: "https://accounts.example.com",
        delegatedIssuer: "accounts.example.com",
      },
    ];

    for (const testCase of cases) {
      const validated = await createPreflightToken({
        issuer: testCase.claimedIssuer,
      });
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () =>
          Promise.resolve([[`iss=${testCase.delegatedIssuer}`]]),
      });

      assert.equal(result.ok, true);
      assert.equal(result.value.issuer, "accounts.example.com");
    }
  });

  void it("normalizes host casing and one trailing dot", async () => {
    const validated = await createPreflightToken({
      issuer: "https://ACCOUNTS.Example.COM./",
    });
    const result = await verifyDnsDelegation({
      token: validated,
      resolveTxt: () => Promise.resolve([["iss=Accounts.Example.Com."]]),
    });

    assert.equal(result.ok, true);
    assert.equal(result.value.issuer, "accounts.example.com");
  });

  void it("queries DNS even when the issuer equals the email domain", async () => {
    const validated = await createPreflightToken({
      issuer: "example.com",
    });
    const resolver = createResolveTxtFixture([["iss=example.com"]]);

    const result = await verifyDnsDelegation({
      token: validated,
      resolveTxt: resolver.resolveTxt,
    });

    assert.equal(result.ok, true);
    assert.deepEqual(resolver.calls, ["_email-verification.example.com"]);
  });

  void it("leaves TXT resolution unbounded when timeoutMs is null", async () => {
    const validated = await createPreflightToken();
    const result = await verifyDnsDelegation({
      token: validated,
      timeoutMs: null,
      resolveTxt: () => Promise.resolve([["iss=accounts.example.com"]]),
    });

    assert.equal(result.ok, true);
  });

  void it("times out TXT resolution without starting later work", async (testContext) => {
    const validated = await createPreflightToken();
    // Hold time until the callback starts; CPU load must not consume the
    // one-millisecond budget before this test reaches the pending lookup.
    let clock = 0;
    testContext.mock.method(performance, "now", () => clock);
    const deferreds: {
      cleanup(): void;
      fallbackReached(): boolean;
    }[] = [];
    let markLookupStarted!: () => void;
    const lookupStarted = new Promise<void>((resolve) => {
      markLookupStarted = resolve;
    });

    let result: Parameters<typeof assertVerificationError>[0];
    try {
      const pending = verifyDnsDelegation({
        token: validated,
        timeoutMs: 1,
        resolveTxt: () => {
          clock = 2;
          markLookupStarted();
          const deferred = boundedDeferred([["iss=accounts.example.com"]], 250);
          deferreds.push(deferred);
          return deferred.promise;
        },
      });
      result = await withinFixtureWatchdogs(lookupStarted, pending, 1_000);

      assertVerificationError(result, {
        stage: "dns",
        code: "REQUEST_TIMEOUT",
        cause: "absent",
      });
      assert.match(result.error.message, /TXT lookup/);
      assert.ok(
        result.error.message.includes("_email-verification.example.com"),
      );
    } finally {
      for (const deferred of deferreds) deferred.cleanup();
    }
    assert.equal(deferreds.length, 1);
    assert.equal(
      deferreds.every((deferred) => !deferred.fallbackReached()),
      true,
    );
  });

  void it("aborts TXT resolution and ignores a late rejection", async () => {
    const validated = await createPreflightToken();
    const controller = new AbortController();
    let rejectLookup!: (cause: unknown) => void;
    let markLookupStarted!: () => void;
    const deferreds: {
      cleanup(): void;
      fallbackReached(): boolean;
    }[] = [];
    const lookupStarted = new Promise<void>((resolve) => {
      markLookupStarted = resolve;
    });

    try {
      const pending = verifyDnsDelegation({
        token: validated,
        signal: controller.signal,
        timeoutMs: null,
        resolveTxt: () => {
          markLookupStarted();
          const deferred = boundedDeferred([["iss=accounts.example.com"]], 250);
          deferreds.push(deferred);
          const lateRejection = new Promise<string[][]>((_resolve, reject) => {
            rejectLookup = reject;
          });
          controller.abort("DO_NOT_EXPOSE");
          return Promise.race([deferred.promise, lateRejection]);
        },
      });
      const result = await withinFixtureWatchdogs(
        lookupStarted,
        pending,
        1_000,
      );
      assertVerificationError(result, {
        stage: "dns",
        code: "REQUEST_ABORTED",
        cause: "absent",
      });
      assert.match(result.error.message, /TXT lookup/);
      assert.ok(
        result.error.message.includes("_email-verification.example.com"),
      );
      assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);

      rejectLookup(new Error("late DNS failure"));
      await new Promise<void>((resolve) => setImmediate(resolve));
    } finally {
      for (const deferred of deferreds) deferred.cleanup();
    }
    assert.equal(deferreds.length, 1);
    assert.equal(
      deferreds.every((deferred) => !deferred.fallbackReached()),
      true,
    );
  });

  void it("rejects absent delegation records", async () => {
    const validated = await createPreflightToken();
    const recordSets = [[], [[]], [["v=unrelated"]]];

    for (const records of recordSets) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => Promise.resolve(records),
      });

      assertDnsError(result, "DNS_DELEGATION_MISSING", "absent");
    }
  });

  void it("rejects malformed delegation records", async () => {
    const validated = await createPreflightToken();
    const result = await verifyDnsDelegation({
      token: validated,
      resolveTxt: () => Promise.resolve([["iss="]]),
    });

    assertDnsError(result, "DNS_DELEGATION_MISSING", "present");
  });

  void it("rejects more than one TXT record as ambiguous", async () => {
    const validated = await createPreflightToken();
    const result = await verifyDnsDelegation({
      token: validated,
      resolveTxt: () =>
        Promise.resolve([["iss=accounts.example.com"], ["v=unrelated"]]),
    });

    assertDnsError(result, "DNS_DELEGATION_AMBIGUOUS", "absent");
  });

  void it("rejects multiple issuer values as ambiguous", async () => {
    const validated = await createPreflightToken();
    const recordSets = [
      [["iss=accounts.example.com"], ["iss=backup.example.com"]],
      [["iss=accounts.example.com iss=backup.example.com"]],
    ];

    for (const records of recordSets) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => Promise.resolve(records),
      });

      assertDnsError(result, "DNS_DELEGATION_AMBIGUOUS", "absent");
    }
  });

  void it("rejects issuer values containing injected URL components", async () => {
    const validated = await createPreflightToken();
    const invalidIssuers = [
      " accounts.example.com",
      "accounts.example.com ",
      "accounts.example.com/path",
      "http://accounts.example.com",
      "https://user@accounts.example.com",
      "https://accounts.example.com/path",
      "https://accounts.example.com?query=value",
      "https://accounts.example.com#fragment",
      "https://accounts.example.com:8443",
    ];

    for (const issuer of invalidIssuers) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => Promise.resolve([[`iss=${issuer}`]]),
      });

      assertDnsError(result, "DNS_DELEGATION_MISSING", "absent");
    }
  });

  void it("requires an exact match rather than a hostname suffix match", async () => {
    const validated = await createPreflightToken();
    const mismatches = [
      "other.example.com",
      "evilaccounts.example.com",
      "accounts.example.com.evil.test",
    ];

    for (const issuer of mismatches) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => Promise.resolve([[`iss=${issuer}`]]),
      });

      assertDnsError(result, "ISSUER_MISMATCH", "absent");
    }
  });

  void it("turns DNS errors and arbitrary rejections into failures", async () => {
    const validated = await createPreflightToken();
    const failures: unknown[] = [
      Object.assign(new Error("name not found"), { code: "ENOTFOUND" }),
      Object.assign(new Error("no records"), { code: "ENODATA" }),
      Object.assign(new Error("lookup timed out"), { code: "ETIMEOUT" }),
      "resolver rejected",
      { problem: "offline" },
    ];

    for (const failure of failures) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => ({
          then(_resolve: unknown, reject: (reason: unknown) => void) {
            reject(failure);
          },
        }),
      });

      assertDnsError(result, "DNS_LOOKUP_FAILED", "present");
      if (result.ok) assert.fail("Expected DNS lookup to fail.");
      assert.equal(typeof result.error.cause, "string");
    }
  });

  void it("contains hostile resolver rejection values", async () => {
    const validated = await createPreflightToken();
    const throwingPrototype = new Proxy(
      {},
      {
        getPrototypeOf() {
          throw new Error("prototype unavailable");
        },
      },
    );
    const throwingMessage = new Proxy(new Error("network down"), {
      get(target, property, receiver) {
        if (property === "message") throw new Error("message unavailable");
        const value: unknown = Reflect.get(target, property, receiver);
        return value;
      },
    });

    for (const failure of [throwingPrototype, throwingMessage]) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => ({
          then(_resolve: unknown, reject: (reason: unknown) => void) {
            reject(failure);
          },
        }),
      });

      assertDnsError(result, "DNS_LOOKUP_FAILED", "present");
      if (result.ok) assert.fail("Expected DNS lookup to fail.");
      assert.equal(result.error.cause, "Unknown error");
    }
  });

  void it("rejects malformed resolver output without throwing", async () => {
    const validated = await createPreflightToken();
    const hostileRecords = new Proxy(
      {},
      {
        get() {
          throw new Error("records unavailable");
        },
      },
    );
    const outputs: unknown[] = [
      null,
      "iss=accounts.example.com",
      hostileRecords,
    ];

    for (const output of outputs) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => Promise.resolve(output),
      });

      assertDnsError(result, "DNS_LOOKUP_FAILED", "present");
    }
  });

  void it("contains hostile array resolver output without throwing", async () => {
    const validated = await createPreflightToken();
    const hostileRecords = new Proxy<string[][]>([], {
      get(_target, property) {
        if (property === "then") {
          return undefined;
        }
        throw new Error("records unavailable");
      },
    });

    const result = await verifyDnsDelegation({
      token: validated,
      resolveTxt: () => Promise.resolve(hostileRecords),
    });

    assertDnsError(result, "DNS_LOOKUP_FAILED", "present");
  });

  void it("prefers caller cancellation triggered while validating resolver output", async () => {
    const validated = await createPreflightToken();
    const controller = new AbortController();
    const records = new Proxy<string[][]>([["v=unrelated"]], {
      get(target, property, receiver): unknown {
        if (property === "length") controller.abort("DO_NOT_EXPOSE");
        const value: unknown = Reflect.get(target, property, receiver);
        return value;
      },
    });

    const result = await verifyDnsDelegation({
      token: validated,
      signal: controller.signal,
      resolveTxt: () => Promise.resolve(records),
    });

    assertVerificationError(result, {
      stage: "dns",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /TXT lookup response/);
    assert.ok(result.error.message.includes("_email-verification.example.com"));
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  void it("prefers caller cancellation when resolver output throws during validation", async () => {
    const token = await createPreflightToken();
    const controller = new AbortController();
    const records = new Proxy<string[][]>([], {
      get(target, property, receiver): unknown {
        if (property === "then") return undefined;
        if (property === "length") {
          controller.abort("DO_NOT_EXPOSE");
          throw new Error("records unavailable");
        }
        return Reflect.get(target, property, receiver);
      },
    });

    const result = await verifyDnsDelegation({
      token,
      signal: controller.signal,
      resolveTxt: () => Promise.resolve(records),
    });

    assertVerificationError(result, {
      stage: "dns",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /TXT lookup response/);
    assert.ok(result.error.message.includes("_email-verification.example.com"));
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  void it("checks caller cancellation after resolver output validation", async () => {
    const validated = await createPreflightToken();
    const controller = new AbortController();
    const records = new Proxy<string[][]>([["iss=accounts.example.com"]], {
      get(target, property, receiver): unknown {
        if (property === "then") return undefined;
        if (property === "length") {
          queueMicrotask(() => {
            controller.abort("DO_NOT_EXPOSE");
          });
        }
        return Reflect.get(target, property, receiver);
      },
    });

    const result = await verifyDnsDelegation({
      token: validated,
      signal: controller.signal,
      resolveTxt: () => Promise.resolve(records),
    });

    assertVerificationError(result, {
      stage: "dns",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /DNS verification/);
    assert.equal(JSON.stringify(result).includes("DO_NOT_EXPOSE"), false);
  });

  void it("checks caller cancellation before inconsistent preflight issuer validation", async () => {
    const token = await createPreflightToken();
    token.issuer = "different.example.com";
    const controller = new AbortController();
    controller.abort("DO_NOT_EXPOSE");
    let calls = 0;

    const result = await verifyDnsDelegation({
      token,
      signal: controller.signal,
      resolveTxt: () => {
        calls += 1;
        return Promise.resolve([]);
      },
    });

    assertVerificationError(result, {
      stage: "dns",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /DNS verification/);
    assert.equal(calls, 0);
  });

  void it("checks caller cancellation before DNS semantic work", async () => {
    const validated = await createPreflightToken();
    const controller = new AbortController();
    controller.abort("DO_NOT_EXPOSE");
    let resolverCalled = false;

    const result = await verifyDnsDelegation({
      token: validated,
      signal: controller.signal,
      resolveTxt: () => {
        resolverCalled = true;
        return Promise.resolve([["iss=accounts.example.com"]]);
      },
    });

    assertVerificationError(result, {
      stage: "dns",
      code: "REQUEST_ABORTED",
      cause: "absent",
    });
    assert.match(result.error.message, /DNS verification/);
    assert.equal(resolverCalled, false);

    const invalidInputResult = await verifyDnsDelegation({
      token: validated,
      signal: controller.signal,
      timeoutMs: 0,
    });
    assertDnsError(invalidInputResult, "INVALID_INPUT", "present");
  });

  void it("rejects an inconsistent preflight issuer before DNS", async () => {
    const preflight = await createPreflightToken();
    preflight.token.token.evt.claims.iss = "attacker.example.com";
    let resolverCalls = 0;

    const result = await verifyDnsDelegation({
      token: preflight,
      resolveTxt: () => {
        resolverCalls += 1;
        return Promise.resolve([["iss=accounts.example.com"]]);
      },
    });

    assertDnsError(result, "INVALID_INPUT", "absent");
    assert.equal(resolverCalls, 0);
  });

  void it("rejects invalid and hostile public input without throwing", async () => {
    const validated = await createPreflightToken();
    const getterInput = Object.defineProperty(
      { token: validated },
      "resolveTxt",
      {
        enumerable: true,
        get() {
          throw new Error("resolver unavailable");
        },
      },
    );
    const proxyInput = new Proxy(
      {},
      {
        get() {
          throw new Error("input unavailable");
        },
      },
    );
    const inputs: unknown[] = [
      undefined,
      null,
      {},
      { token: validated, resolveTxt: "not a function" },
      { token: validated, signal: {} },
      { token: validated, timeoutMs: 0 },
      { token: validated, timeoutMs: -1 },
      { token: validated, timeoutMs: 1.5 },
      { token: validated, timeoutMs: Number.POSITIVE_INFINITY },
      getterInput,
      proxyInput,
    ];

    for (const input of inputs) {
      const result = await verifyDnsDelegation(input);
      assertDnsError(result, "INVALID_INPUT", "present");
    }
  });

  void it("rejects a throwing token getter without invoking DNS", async () => {
    let resolverCalled = false;
    const token = Object.defineProperty({}, "email", {
      enumerable: true,
      get() {
        throw new Error("email unavailable");
      },
    });

    const result = await verifyDnsDelegation({
      token,
      resolveTxt: () => {
        resolverCalled = true;
        return Promise.resolve([["iss=accounts.example.com"]]);
      },
    });

    assertDnsError(result, "INVALID_INPUT", "present");
    assert.equal(resolverCalled, false);
  });

  void it("rejects ASCII whitespace and controls in a delegated HTTPS authority", async () => {
    const validated = await createPreflightToken();
    const invalidIssuers = [
      "https://accounts.\texample.com",
      "https://accounts.\rexample.com",
      "https://accounts.\nexample.com",
      "https://accounts.\u000bexample.com",
      "https://accounts. example.com",
      "https://accounts.\u007fexample.com",
    ];

    for (const issuer of invalidIssuers) {
      const result = await verifyDnsDelegation({
        token: validated,
        resolveTxt: () => Promise.resolve([[`iss=${issuer}`]]),
      });

      assertDnsError(result, "DNS_DELEGATION_MISSING", "absent");
    }
  });

  void it("reports distinct canonical issuer whitespace diagnostics", () => {
    for (const issuer of [
      " accounts.example.com",
      "accounts.example.com ",
      "\u00a0accounts.example.com",
    ]) {
      const result = canonicalIssuer(issuer);
      assertDnsError(result, "INVALID_INPUT", "absent");
      assert.equal(result.ok, false);
      assert.match(result.error.message, /surrounding whitespace/i);
    }

    const result = canonicalIssuer("accounts.\texample.com");
    assertDnsError(result, "INVALID_INPUT", "absent");
    assert.equal(result.ok, false);
    assert.match(result.error.message, /ASCII.*(whitespace|control)/i);
  });

  void it("contains hostile issuer values that throw during schema parsing", () => {
    const input = Object.defineProperty({}, "length", {
      get() {
        throw new Error("length unavailable");
      },
    });
    let result: ReturnType<typeof canonicalIssuer> | undefined;

    assert.doesNotThrow(() => {
      result = canonicalIssuer(input);
    });
    assert.ok(result !== undefined);
    assertDnsError(result, "INVALID_INPUT", "present");
  });

  void it("canonicalizes valid DNS hostname boundaries", () => {
    const hostnameAtMaxLength = [63, 63, 63, 61]
      .map((length, index) => String.fromCharCode(97 + index).repeat(length))
      .join(".");
    const validCases = [
      {
        name: "mixed case hostname",
        input: "Accounts.Example.COM",
        expected: "accounts.example.com",
      },
      {
        name: "one trailing dot",
        input: "accounts.example.com.",
        expected: "accounts.example.com",
      },
      {
        name: "one-character label",
        input: "a.example.com",
        expected: "a.example.com",
      },
      {
        name: "253-character hostname",
        input: hostnameAtMaxLength,
        expected: hostnameAtMaxLength,
      },
    ];

    for (const testCase of validCases) {
      const result = canonicalIssuer(testCase.input);
      assert.equal(result.ok, true, testCase.name);
      assert.equal(result.value, testCase.expected, testCase.name);
    }
  });

  void it("rejects invalid DNS hostname boundaries independently", () => {
    const hostnameOverMaxLength = [63, 63, 63, 62]
      .map((length, index) => String.fromCharCode(97 + index).repeat(length))
      .join(".");
    const invalidCases = [
      { name: "empty hostname", input: "" },
      { name: "empty middle label", input: "accounts..example.com" },
      { name: "leading hyphen", input: "-accounts.example.com" },
      { name: "trailing hyphen", input: "accounts.example.com-" },
      { name: "two trailing dots", input: "accounts.example.com.." },
      { name: "254-character hostname", input: hostnameOverMaxLength },
    ];

    for (const testCase of invalidCases) {
      assertDnsError(
        canonicalIssuer(testCase.input),
        "INVALID_INPUT",
        testCase.input === "" ? "present" : "absent",
        testCase.name,
      );
    }
  });

  void it("accepts strict HTTPS issuer URL boundaries", () => {
    const validCases = [
      ["https://Accounts.Example.COM/", "accounts.example.com"],
      ["HTTPS://accounts.example.com/", "accounts.example.com"],
      ["https://accounts.example.com:443", "accounts.example.com"],
    ] as const;

    for (const [input, expected] of validCases) {
      const result = canonicalIssuer(input);
      assert.equal(result.ok, true, input);
      assert.equal(result.value, expected, input);
    }
  });

  void it("rejects one invalid HTTPS URL component per boundary case", () => {
    const invalidCases = [
      { name: "malformed URL", input: "https://[" },
      { name: "unsupported protocol", input: "http://accounts.example.com" },
      {
        name: "prefixed HTTPS scheme",
        input: "custom:https://accounts.example.com",
      },
      {
        name: "prefixed HTTPS scheme with root path",
        input: "prefixhttps://accounts.example.com/",
      },
      { name: "username", input: "https://user@accounts.example.com" },
      { name: "password", input: "https://:pass@accounts.example.com" },
      {
        name: "non-default port",
        input: "https://accounts.example.com:8443",
      },
      { name: "path", input: "https://accounts.example.com/path" },
      { name: "query", input: "https://accounts.example.com?query=value" },
      { name: "empty query", input: "https://accounts.example.com?" },
      { name: "fragment", input: "https://accounts.example.com#fragment" },
      { name: "empty fragment", input: "https://accounts.example.com#" },
      {
        name: "prefix before URL",
        input: "prefixhttps://accounts.example.com",
      },
      {
        name: "suffix after URL",
        input: "https://accounts.example.com/suffix",
      },
      {
        name: "normalized-away dot path",
        input: "https://accounts.example.com/./",
      },
      {
        name: "normalized-away parent path",
        input: "https://accounts.example.com/a/..",
      },
      {
        name: "normalized-away encoded-dot path",
        input: "https://accounts.example.com/%2e/",
      },
      {
        name: "backslash path",
        input: "https://accounts.example.com\\path",
      },
    ];

    for (const testCase of invalidCases) {
      assertDnsError(
        canonicalIssuer(testCase.input),
        "INVALID_INPUT",
        "absent",
        testCase.name,
      );
    }
  });
});

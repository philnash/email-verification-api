import assert from "node:assert/strict";
import { describe, it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { jsonValue, utf16Text } from "./helpers/property-arbitraries.js";
import {
  err,
  errorCause,
  isErr,
  isOk,
  ok,
  VerificationErrorCodeSchema,
  VerificationErrorSchema,
  VerificationStageSchema,
} from "../src/result.js";
import type { VerificationError } from "../src/result.js";

void it("normalizes generated JSON causes and preserves Error messages verbatim", () => {
  fc.assert(
    fc.property(jsonValue, utf16Text, (value, message) => {
      assert.equal(
        errorCause(value),
        typeof value === "string" ? value : JSON.stringify(value),
      );
      assert.equal(errorCause(new Error(message)), message);
    }),
    propertyParameters,
  );
});

void describe("Result", () => {
  void it("constructs and narrows success", () => {
    const result = ok("verified");
    assert.equal(isOk(result), true);
    assert.equal(isErr(result), false);
    assert.deepEqual(result, { ok: true, value: "verified" });
  });

  void it("constructs and narrows failure", () => {
    const error: VerificationError = {
      stage: "parse",
      code: "TOKEN_MALFORMED",
      message: "The token is malformed.",
    };
    const result = err(error);
    assert.equal(isErr(result), true);
    assert.equal(isOk(result), false);
    assert.deepEqual(result, { ok: false, error });
  });

  void it("accepts every supported verification stage and error code", () => {
    const stages = [
      "input",
      "parse",
      "expected-values",
      "dns",
      "issuer",
      "key-binding",
    ];
    const codes = [
      "INVALID_INPUT",
      "TOKEN_MALFORMED",
      "DISCLOSURE_INVALID",
      "EMAIL_MISMATCH",
      "EMAIL_NOT_VERIFIED",
      "NONCE_MISMATCH",
      "AUDIENCE_MISMATCH",
      "TOKEN_EXPIRED",
      "TOKEN_NOT_YET_VALID",
      "REQUEST_ABORTED",
      "REQUEST_TIMEOUT",
      "DNS_LOOKUP_FAILED",
      "DNS_DELEGATION_MISSING",
      "DNS_DELEGATION_AMBIGUOUS",
      "ISSUER_MISMATCH",
      "METADATA_FETCH_FAILED",
      "METADATA_INVALID",
      "JWKS_FETCH_FAILED",
      "JWKS_INVALID",
      "ALGORITHM_UNSUPPORTED",
      "EVT_SIGNATURE_INVALID",
      "KB_SIGNATURE_INVALID",
      "SD_HASH_MISMATCH",
    ];

    assert.deepEqual(VerificationStageSchema.options, stages);
    assert.deepEqual(VerificationErrorCodeSchema.options, codes);
    for (const stage of stages) {
      assert.equal(
        VerificationErrorSchema.safeParse({
          stage,
          code: codes[0],
          message: "error",
        }).success,
        true,
      );
    }
    for (const code of codes) {
      assert.equal(
        VerificationErrorSchema.safeParse({
          stage: stages[0],
          code,
          message: "error",
        }).success,
        true,
      );
    }
  });

  void it("rejects empty error messages and causes", () => {
    assert.equal(
      VerificationErrorSchema.safeParse({
        stage: "parse",
        code: "TOKEN_MALFORMED",
        message: "",
      }).success,
      false,
    );
    assert.equal(
      VerificationErrorSchema.safeParse({
        stage: "parse",
        code: "TOKEN_MALFORMED",
        message: "error",
        cause: "",
      }).success,
      false,
    );
  });

  void it("normalizes Error, string, and arbitrary causes", () => {
    assert.equal(errorCause(new Error("network down")), "network down");
    assert.equal(errorCause("timeout"), "timeout");
    assert.equal(errorCause({ code: "ENOTFOUND" }), '{"code":"ENOTFOUND"}');
  });

  void it("normalizes non-string Error messages, undefined, and circular causes", () => {
    const nonStringMessage = new Error("network down");
    Object.defineProperty(nonStringMessage, "message", { value: 42 });
    const circular: { self?: unknown } = {};
    circular.self = circular;

    assert.equal(errorCause(nonStringMessage), "Unknown error");
    assert.equal(errorCause(undefined), "undefined");
    assert.equal(errorCause(circular), "[object Object]");
  });

  void it("contains hostile Error inspection and returns a stable fallback", () => {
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

    assert.equal(errorCause(throwingPrototype), "Unknown error");
    assert.equal(errorCause(throwingMessage), "Unknown error");
  });

  void it("contains hostile JSON and string conversion", () => {
    const hostileConversion = {
      toJSON() {
        throw new Error("JSON unavailable");
      },
      [Symbol.toPrimitive]() {
        throw new Error("string conversion unavailable");
      },
    };

    assert.equal(errorCause(hostileConversion), "Unknown error");
  });
});

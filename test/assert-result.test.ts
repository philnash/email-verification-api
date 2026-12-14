import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Result } from "../src/result.js";
import { assertVerificationError } from "./helpers/assert-result.js";

const dnsFailure = {
  ok: false,
  error: {
    stage: "dns",
    code: "DNS_LOOKUP_FAILED",
    message: "The DNS lookup failed.",
    cause: "offline",
  },
} satisfies Result<never>;

void describe("assertVerificationError", () => {
  void it("accepts a useful error and narrows the result", () => {
    const result: Result<unknown> = dnsFailure;

    assertVerificationError(result, {
      stage: "dns",
      code: "DNS_LOOKUP_FAILED",
      cause: "present",
    });

    assert.equal(result.error.cause, "offline");
  });

  void it("rejects an empty error message", () => {
    const result = {
      ok: false,
      error: {
        stage: "dns",
        code: "DNS_LOOKUP_FAILED",
        message: "",
      },
    } as Result<unknown>;

    assert.throws(() => {
      assertVerificationError(result, {
        stage: "dns",
        code: "DNS_LOOKUP_FAILED",
      });
    });
  });

  void it("enforces explicit cause presence and absence", () => {
    assert.throws(() => {
      assertVerificationError(dnsFailure, {
        stage: "dns",
        code: "DNS_LOOKUP_FAILED",
        cause: "absent",
      });
    });

    const withoutCause: Result<unknown> = {
      ok: false,
      error: {
        stage: "dns",
        code: "DNS_DELEGATION_MISSING",
        message: "No issuer delegation was found.",
      },
    };
    assert.throws(() => {
      assertVerificationError(withoutCause, {
        stage: "dns",
        code: "DNS_DELEGATION_MISSING",
        cause: "present",
      });
    });
  });

  void it("includes diagnostic context when an assertion fails", () => {
    assert.throws(() => {
      assertVerificationError(
        dnsFailure,
        {
          stage: "dns",
          code: "DNS_DELEGATION_MISSING",
        },
        "FTP origin boundary",
      );
    }, /FTP origin boundary/);
  });
});

import assert from "node:assert/strict";
import type {
  Result,
  VerificationError,
  VerificationErrorCode,
  VerificationStage,
} from "../../src/result.js";

interface FailedVerificationResult {
  ok: false;
  error: VerificationError;
}

interface ExpectedVerificationError {
  stage: VerificationStage;
  code: VerificationErrorCode;
  cause?: "present" | "absent";
}

export function assertVerificationError(
  result: Result<unknown>,
  expected: ExpectedVerificationError,
  context?: string,
): asserts result is FailedVerificationResult {
  const message = context ?? "";
  assert.equal(result.ok, false, message);
  assert.equal(result.error.stage, expected.stage, message);
  assert.equal(result.error.code, expected.code, message);
  assert.equal(typeof result.error.message, "string", message);
  assert.notEqual(result.error.message.length, 0, message);

  if (expected.cause === "present") {
    const cause = result.error.cause;
    assert.equal(typeof cause, "string", message);
    if (typeof cause === "string") {
      assert.notEqual(cause.length, 0, message);
    }
  } else if (expected.cause === "absent") {
    assert.equal(result.error.cause, undefined, message);
  }
}

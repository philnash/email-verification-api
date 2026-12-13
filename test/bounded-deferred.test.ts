import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  boundedDeferred,
  withinFixtureWatchdogs,
  withinWatchdog,
} from "./helpers/bounded-deferred.js";

void describe("boundedDeferred", () => {
  void it("resolves explicitly and does not reach the fallback", async () => {
    const deferred = boundedDeferred("fallback", 20);

    deferred.resolve("explicit");

    assert.equal(await deferred.promise, "explicit");
    assert.equal(deferred.fallbackReached(), false);
    deferred.cleanup();
  });

  void it("resolves to its fallback after the delay", async () => {
    const deferred = boundedDeferred("fallback", 1);

    assert.equal(await deferred.promise, "fallback");
    assert.equal(deferred.fallbackReached(), true);
    deferred.cleanup();
  });

  void it("makes cleanup idempotently settle an unresolved promise", async () => {
    const deferred = boundedDeferred("fallback", 20);

    deferred.cleanup();
    deferred.cleanup();

    assert.equal(await deferred.promise, "fallback");
    assert.equal(deferred.fallbackReached(), false);
  });

  void it("rejects when the watchdog expires", async () => {
    await assert.rejects(
      withinWatchdog(new Promise<string>(() => undefined), 1),
      /Fixture watchdog expired/,
    );
  });

  void it("settles the verifier guard before surfacing a startup failure", async () => {
    let verifierSettled = false;
    const verifier = new Promise<void>((resolve) => {
      setTimeout(() => {
        verifierSettled = true;
        resolve();
      }, 5);
    });

    await assert.rejects(
      withinFixtureWatchdogs(
        Promise.reject(new Error("fixture callback did not start")),
        verifier,
        100,
      ),
      /fixture callback did not start/,
    );

    assert.equal(verifierSettled, true);
  });
});

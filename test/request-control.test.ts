import assert from "node:assert/strict";
import {
  clearTimeout as clearRealTimeout,
  setTimeout as setRealTimeout,
} from "node:timers";
import { describe, it, type TestContext } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import { jsonValue } from "./helpers/property-arbitraries.js";
import { boundedDeferred } from "./helpers/bounded-deferred.js";
import {
  checkInterruption,
  createRequestControl,
  interruptionResult,
  runControlledOperation as runControlledOperationWithoutWatchdog,
  type ControlledOperationResult,
  type RequestControl,
} from "../src/request-control.js";

const MAX_TIMER_DELAY_MS = 2_147_483_647;
const FALLBACK = Symbol("bounded pending fallback");

void it("matches a model of generated settlement, abort and deadline event sequences", async (testContext) => {
  await fc.assert(
    fc.asyncProperty(
      fc.array(fc.constantFrom("resolve", "reject", "abort", "deadline"), {
        minLength: 1,
        maxLength: 8,
      }),
      fc.nat({ max: 7 }),
      fc.integer({ min: 1, max: 1000 }),
      fc.integer({ min: 1, max: 1000 }),
      jsonValue,
      async (events, burstOffset, overallMs, operationMs, value) => {
        let clock = 0;
        const clockMock = mockClock(testContext, () => clock);
        const timers = mockTimers(testContext);
        const caller = new AbortController();
        const observed = observeAbortSignal(testContext, caller.signal);
        const pending = boundedDeferred<"resolve" | "reject">("resolve", 1000);
        const started = deferred<AbortSignal>();
        const cause = new Error("generated rejection");
        const burstLength = 1 + (burstOffset % events.length);
        const burst = events.slice(0, burstLength);
        const firstSettlement = burst.find(
          (event) => event === "resolve" || event === "reject",
        );
        const expected = burst.includes("abort")
          ? { ok: false, interruption: "aborted" }
          : burst.includes("deadline")
            ? { ok: false, interruption: "timeout" }
            : firstSettlement === "reject"
              ? { ok: false, cause }
              : { ok: true, value };
        try {
          const verification = runControlledOperation(
            createRequestControl({
              signal: caller.signal,
              timeoutMs: overallMs,
              startedAt: 0,
            }),
            operationMs,
            (signal) => {
              started.resolve(signal);
              return pending.promise.then((settlement) => {
                if (settlement === "reject") throw cause;
                return value;
              });
            },
          );
          const operationSignal = await requireOperationStart(
            started.promise,
            verification,
          );
          const apply = (event: string) => {
            if (event === "abort") caller.abort();
            else if (event === "deadline") {
              clock = Math.min(overallMs, operationMs);
              timers.callbacks[0]?.();
            } else pending.resolve(event === "reject" ? "reject" : "resolve");
          };
          burst.forEach(apply);
          const result = await verification;
          assert.deepEqual(result, expected);
          assert.deepEqual(observed.registrations, ["abort"]);
          assert.deepEqual(observed.removals, ["abort"]);
          assert.deepEqual(timers.cleared, timers.handles);
          const interrupted = "interruption" in expected;
          assert.equal(operationSignal.aborted, interrupted);
          // Deliver the remaining events after cleanup: settlement stays final.
          events.slice(burstLength).forEach((event) => {
            if (event === "deadline") clock = Math.min(overallMs, operationMs);
            else apply(event);
          });
          assert.deepEqual(await verification, expected);
          assert.equal(operationSignal.aborted, interrupted);
        } finally {
          pending.cleanup();
          clockMock.mock.restore();
          timers.setTimeoutMock.mock.restore();
          timers.clearTimeoutMock.mock.restore();
          testContext.mock.restoreAll();
        }
      },
    ),
    {
      ...propertyParameters,
      numRuns: 200,
      examples: [
        [["resolve", "abort"], 1, 10, 20, null],
        [["reject", "deadline"], 1, 20, 10, null],
        [["deadline", "abort"], 1, 10, 20, null],
        [["resolve", "abort", "deadline"], 0, 10, 20, null],
      ],
    },
  );
});

function runControlledOperation<T>(
  control: RequestControl,
  timeoutMs: number | null,
  operation: (signal: AbortSignal) => PromiseLike<T>,
): Promise<ControlledOperationResult<T>> {
  return requireEarlyResult(
    runControlledOperationWithoutWatchdog(control, timeoutMs, operation),
  );
}

function boundedPending<T>(fallback: T, delayMs = 250) {
  let timer: NodeJS.Timeout | undefined;
  let settle!: (value: T) => void;
  return {
    promise: new Promise<T>((resolve) => {
      settle = resolve;
      timer = setTimeout(() => {
        resolve(fallback);
      }, delayMs);
    }),
    cleanup() {
      if (timer !== undefined) clearTimeout(timer);
      settle(fallback);
    },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

function resolveThen<T>(value: T, afterSettlement: () => void): PromiseLike<T> {
  return {
    then: ((resolve: ((value: T) => unknown) | null | undefined) => {
      resolve?.(value);
      afterSettlement();
      return Promise.resolve(undefined);
    }) as PromiseLike<T>["then"],
  };
}

function rejectThen(cause: unknown, afterSettlement: () => void) {
  return {
    then: ((
      _resolve: ((value: never) => unknown) | null | undefined,
      reject: ((cause: unknown) => unknown) | null | undefined,
    ) => {
      reject?.(cause);
      afterSettlement();
      return Promise.resolve(undefined);
    }) as PromiseLike<never>["then"],
  };
}

async function requireOperationStart<T>(
  started: Promise<AbortSignal>,
  verification: Promise<T>,
): Promise<AbortSignal> {
  let watchdog: NodeJS.Timeout | undefined;
  try {
    const outcome = await Promise.race([
      started.then((signal) => ({ kind: "started" as const, signal })),
      verification.then((result) => ({ kind: "finished" as const, result })),
      new Promise<{ kind: "watchdog" }>((resolve) => {
        watchdog = setRealTimeout(() => {
          resolve({ kind: "watchdog" });
        }, 5);
      }),
    ]);
    assert.equal(outcome.kind, "started", "operation must start promptly");
    assert.ok("signal" in outcome);
    return outcome.signal;
  } finally {
    if (watchdog !== undefined) clearRealTimeout(watchdog);
  }
}

async function requireEarlyResult<T>(verification: Promise<T>): Promise<T> {
  let watchdog: NodeJS.Timeout | undefined;
  try {
    const outcome = await Promise.race([
      verification.then((result) => ({ kind: "finished" as const, result })),
      new Promise<{ kind: "watchdog" }>((resolve) => {
        watchdog = setRealTimeout(() => {
          resolve({ kind: "watchdog" });
        }, 10);
      }),
    ]);
    assert.equal(
      outcome.kind,
      "finished",
      "interruption must settle before the bounded fallback",
    );
    assert.ok("result" in outcome);
    return outcome.result;
  } finally {
    if (watchdog !== undefined) clearRealTimeout(watchdog);
  }
}

function observeAbortSignal(
  testContext: TestContext,
  signal: AbortSignal,
  afterRegistration?: () => void,
) {
  const originalAdd = signal.addEventListener.bind(signal);
  const originalRemove = signal.removeEventListener.bind(signal);
  const registrations: string[] = [];
  const removals: string[] = [];

  testContext.mock.method(signal, "addEventListener", ((
    ...args: Parameters<AbortSignal["addEventListener"]>
  ) => {
    registrations.push(args[0]);
    afterRegistration?.();
    originalAdd(...args);
  }) as AbortSignal["addEventListener"]);
  testContext.mock.method(signal, "removeEventListener", ((
    ...args: Parameters<AbortSignal["removeEventListener"]>
  ) => {
    removals.push(args[0]);
    originalRemove(...args);
  }) as AbortSignal["removeEventListener"]);

  return { registrations, removals };
}

function mockClock(testContext: TestContext, read: () => number) {
  return testContext.mock.method(performance, "now", read);
}

function mockTimers(testContext: TestContext) {
  const handles: NodeJS.Timeout[] = [];
  const callbacks: (() => void)[] = [];
  const delays: (number | undefined)[] = [];
  const cleared: (NodeJS.Timeout | number | undefined)[] = [];

  const setTimeoutMock = testContext.mock.method(globalThis, "setTimeout", ((
    callback: () => void,
    delay?: number,
  ) => {
    const handle = { index: handles.length } as unknown as NodeJS.Timeout;
    handles.push(handle);
    callbacks.push(callback);
    delays.push(delay);
    return handle;
  }) as typeof setTimeout);
  const clearTimeoutMock = testContext.mock.method(
    globalThis,
    "clearTimeout",
    ((handle: NodeJS.Timeout | number | undefined) => {
      cleared.push(handle);
    }) as typeof clearTimeout,
  );

  return {
    callbacks,
    cleared,
    clearTimeoutMock,
    delays,
    handles,
    setTimeoutMock,
  };
}

void describe("request control", () => {
  void it("constructs exact controls for supplied and omitted options", (testContext) => {
    mockClock(testContext, () => 100);
    const controller = new AbortController();

    assert.deepEqual(createRequestControl({ timeoutMs: 25 }), {
      deadlineAt: 125,
    });
    assert.deepEqual(createRequestControl({ timeoutMs: 25, startedAt: 100 }), {
      deadlineAt: 125,
    });
    assert.deepEqual(
      createRequestControl({ signal: undefined, timeoutMs: null }),
      {},
    );
    assert.deepEqual(
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
      { signal: controller.signal },
    );
  });

  void it("checks deadline equality and gives caller abort precedence", (testContext) => {
    let now = 124;
    mockClock(testContext, () => now);
    const controller = new AbortController();
    const control = createRequestControl({
      signal: controller.signal,
      timeoutMs: 25,
      startedAt: 100,
    });

    assert.equal(checkInterruption({}), undefined);
    assert.equal(checkInterruption(control), undefined);
    now = 125;
    assert.equal(checkInterruption(control), "timeout");
    controller.abort("DO_NOT_EXPOSE");
    assert.equal(checkInterruption(control), "aborted");
  });

  void it("returns a successful unbounded operation without scheduling a timer", async (testContext) => {
    const timers = mockTimers(testContext);
    let operationCalls = 0;
    let operationSignal: AbortSignal | undefined;
    const result = await runControlledOperation(
      createRequestControl({ timeoutMs: null }),
      null,
      (signal) => {
        operationCalls += 1;
        operationSignal = signal;
        return Promise.resolve("complete");
      },
    );

    assert.deepEqual(result, { ok: true, value: "complete" });
    assert.equal(operationCalls, 1);
    assert.equal(operationSignal?.aborted, false);
    assert.deepEqual(timers.handles, []);
    assert.deepEqual(timers.cleared, []);
  });

  void it("returns synchronous operation throws as causes", async () => {
    const cause = new Error("synchronous failure");
    let operationCalls = 0;
    const result = await runControlledOperation(
      createRequestControl({ timeoutMs: null }),
      null,
      () => {
        operationCalls += 1;
        throw cause;
      },
    );

    assert.deepEqual(result, { ok: false, cause });
    assert.equal(operationCalls, 1);
  });

  void it("returns rejected operations as causes", async () => {
    const cause = new Error("asynchronous failure");
    let operationCalls = 0;
    const result = await runControlledOperation(
      createRequestControl({ timeoutMs: null }),
      null,
      () => {
        operationCalls += 1;
        return Promise.reject(cause);
      },
    );

    assert.deepEqual(result, { ok: false, cause });
    assert.equal(operationCalls, 1);
  });

  void it("does not register or invoke an operation after an existing abort", async (testContext) => {
    const controller = new AbortController();
    controller.abort("DO_NOT_EXPOSE");
    const observed = observeAbortSignal(testContext, controller.signal);
    let operationCalls = 0;

    const result = await runControlledOperation(
      createRequestControl({
        signal: controller.signal,
        timeoutMs: 0,
        startedAt: 0,
      }),
      0,
      () => {
        operationCalls += 1;
        return Promise.resolve("must not run");
      },
    );

    assert.deepEqual(result, { ok: false, interruption: "aborted" });
    assert.equal(operationCalls, 0);
    assert.deepEqual(observed.registrations, []);
    assert.deepEqual(observed.removals, []);
    assert.equal("cause" in result, false);
  });

  void it("cleans up when abort happens during listener registration", async (testContext) => {
    const controller = new AbortController();
    const timers = mockTimers(testContext);
    mockClock(testContext, () => 0);
    const observed = observeAbortSignal(testContext, controller.signal, () => {
      controller.abort("DO_NOT_EXPOSE");
    });
    let operationCalls = 0;

    const result = await runControlledOperation(
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
      10,
      () => {
        operationCalls += 1;
        return Promise.resolve("must not run");
      },
    );

    assert.deepEqual(result, { ok: false, interruption: "aborted" });
    assert.equal(operationCalls, 0);
    assert.deepEqual(observed.registrations, ["abort"]);
    assert.deepEqual(observed.removals, ["abort"]);
    assert.deepEqual(timers.handles, []);
    assert.deepEqual(timers.cleared, []);
  });

  void it("does not start a deferred operation after immediate cancellation", async () => {
    const controller = new AbortController();
    let operationCalls = 0;
    const verification = runControlledOperation(
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
      null,
      () => {
        operationCalls += 1;
        return Promise.resolve("must not run");
      },
    );

    controller.abort("DO_NOT_EXPOSE");

    assert.deepEqual(await verification, {
      ok: false,
      interruption: "aborted",
    });
    assert.equal(operationCalls, 0);
  });

  void it("aborts a pending operation and removes its caller listener", async (testContext) => {
    const controller = new AbortController();
    const observed = observeAbortSignal(testContext, controller.signal);
    const started = deferred<AbortSignal>();
    let operationCalls = 0;
    let fixture: ReturnType<typeof boundedPending<typeof FALLBACK>> | undefined;

    try {
      const verification = runControlledOperation(
        createRequestControl({ signal: controller.signal, timeoutMs: null }),
        null,
        (signal) => {
          operationCalls += 1;
          fixture = boundedPending(FALLBACK);
          started.resolve(signal);
          return fixture.promise;
        },
      );
      const operationSignal = await requireOperationStart(
        started.promise,
        verification,
      );
      controller.abort("DO_NOT_EXPOSE");
      const result = await requireEarlyResult(verification);

      assert.deepEqual(result, { ok: false, interruption: "aborted" });
      assert.equal(operationCalls, 1);
      assert.equal(operationSignal.aborted, true);
      assert.deepEqual(observed.registrations, ["abort"]);
      assert.deepEqual(observed.removals, ["abort"]);
      assert.equal("cause" in result, false);
    } finally {
      fixture?.cleanup();
    }
  });

  void it("clears an active deadline timer when caller abort interrupts a pending operation", async (testContext) => {
    const controller = new AbortController();
    const observed = observeAbortSignal(testContext, controller.signal);
    const timers = mockTimers(testContext);
    mockClock(testContext, () => 0);
    const started = deferred<AbortSignal>();
    let fixture: ReturnType<typeof boundedPending<typeof FALLBACK>> | undefined;

    try {
      const verification = runControlledOperation(
        createRequestControl({ signal: controller.signal, timeoutMs: null }),
        10,
        (signal) => {
          fixture = boundedPending(FALLBACK);
          started.resolve(signal);
          return fixture.promise;
        },
      );
      const operationSignal = await requireOperationStart(
        started.promise,
        verification,
      );
      const deadlineTimer = timers.handles[0];
      assert.ok(deadlineTimer);
      assert.equal(timers.delays[0], 10);

      controller.abort("DO_NOT_EXPOSE");
      const result = await requireEarlyResult(verification);

      assert.deepEqual(result, { ok: false, interruption: "aborted" });
      assert.equal(operationSignal.aborted, true);
      assert.equal("cause" in result, false);
      assert.deepEqual(observed.removals, ["abort"]);
      assert.deepEqual(timers.cleared, [deadlineTimer]);
    } finally {
      fixture?.cleanup();
    }
  });

  void it("times out a pending operation and aborts its operation signal", async () => {
    const started = deferred<AbortSignal>();
    let operationCalls = 0;
    let fixture: ReturnType<typeof boundedPending<typeof FALLBACK>> | undefined;

    try {
      const verification = runControlledOperation(
        createRequestControl({ timeoutMs: null }),
        2,
        (signal) => {
          operationCalls += 1;
          fixture = boundedPending(FALLBACK);
          started.resolve(signal);
          return fixture.promise;
        },
      );
      const operationSignal = await requireOperationStart(
        started.promise,
        verification,
      );
      const result = await requireEarlyResult(verification);

      assert.deepEqual(result, { ok: false, interruption: "timeout" });
      assert.equal(operationCalls, 1);
      assert.equal(operationSignal.aborted, true);
    } finally {
      fixture?.cleanup();
    }
  });

  void it("keeps interruption after later dependency resolution or rejection", async () => {
    for (const lateOutcome of ["resolve", "reject"] as const) {
      const controller = new AbortController();
      const started = deferred<AbortSignal>();
      let fixture:
        ReturnType<typeof boundedPending<typeof FALLBACK>> | undefined;

      try {
        const verification = runControlledOperation(
          createRequestControl({ signal: controller.signal, timeoutMs: null }),
          null,
          (signal) => {
            fixture = boundedPending(FALLBACK);
            started.resolve(signal);
            return lateOutcome === "resolve"
              ? fixture.promise
              : fixture.promise.then(() =>
                  Promise.reject(new Error("late dependency rejection")),
                );
          },
        );
        const operationSignal = await requireOperationStart(
          started.promise,
          verification,
        );
        controller.abort("DO_NOT_EXPOSE");
        const result = await requireEarlyResult(verification);
        assert.ok(fixture);
        fixture.cleanup();
        await Promise.resolve();

        assert.deepEqual(result, { ok: false, interruption: "aborted" });
        assert.equal(operationSignal.aborted, true);
      } finally {
        fixture?.cleanup();
      }
    }
  });

  void it("prefers caller abort when timeout and abort become observable together", async () => {
    const controller = new AbortController();
    const started = deferred<AbortSignal>();
    let fixture: ReturnType<typeof boundedPending<typeof FALLBACK>> | undefined;

    try {
      const verification = runControlledOperation(
        createRequestControl({ signal: controller.signal, timeoutMs: null }),
        2,
        (signal) => {
          fixture = boundedPending(FALLBACK);
          signal.addEventListener("abort", () => {
            controller.abort("SECRET");
          });
          started.resolve(signal);
          return fixture.promise;
        },
      );
      const operationSignal = await requireOperationStart(
        started.promise,
        verification,
      );
      const result = await requireEarlyResult(verification);

      assert.deepEqual(result, { ok: false, interruption: "aborted" });
      assert.equal(operationSignal.aborted, true);
      assert.equal("cause" in result, false);
    } finally {
      fixture?.cleanup();
    }
  });

  void it("cleans up caller and timer resources after success", async (testContext) => {
    const controller = new AbortController();
    const observed = observeAbortSignal(testContext, controller.signal);
    const timers = mockTimers(testContext);
    mockClock(testContext, () => 0);

    const result = await runControlledOperation(
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
      10,
      () => Promise.resolve("complete"),
    );

    assert.deepEqual(result, { ok: true, value: "complete" });
    assert.deepEqual(observed.registrations, ["abort"]);
    assert.deepEqual(observed.removals, ["abort"]);
    assert.deepEqual(timers.delays, [10]);
    assert.deepEqual(timers.cleared, [timers.handles[0]]);
  });

  void it("cleans up caller and timer resources after failure", async (testContext) => {
    const controller = new AbortController();
    const observed = observeAbortSignal(testContext, controller.signal);
    const timers = mockTimers(testContext);
    mockClock(testContext, () => 0);
    const cause = new Error("dependency failed");

    const result = await runControlledOperation(
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
      10,
      () => Promise.reject(cause),
    );

    assert.deepEqual(result, { ok: false, cause });
    assert.deepEqual(observed.registrations, ["abort"]);
    assert.deepEqual(observed.removals, ["abort"]);
    assert.deepEqual(timers.delays, [10]);
    assert.deepEqual(timers.cleared, [timers.handles[0]]);
  });

  void it("reports abort immediately after successful settlement", async () => {
    const controller = new AbortController();
    const result = await runControlledOperation(
      createRequestControl({ signal: controller.signal, timeoutMs: null }),
      null,
      () =>
        resolveThen("settled", () => {
          controller.abort("DO_NOT_EXPOSE");
        }),
    );

    assert.deepEqual(result, { ok: false, interruption: "aborted" });
  });

  void it("reports timeout immediately after successful settlement", async (testContext) => {
    let now = 0;
    mockClock(testContext, () => now);
    const timers = mockTimers(testContext);

    const result = await runControlledOperation(
      createRequestControl({ timeoutMs: null }),
      10,
      () =>
        resolveThen("settled", () => {
          now = 10;
        }),
    );

    assert.deepEqual(result, { ok: false, interruption: "timeout" });
    assert.deepEqual(timers.cleared, [timers.handles[0]]);
  });

  void it("gives interruption precedence over just-settled rejection", async (testContext) => {
    const abortController = new AbortController();
    const abortCause = new Error("abort dependency failure");
    const aborted = await runControlledOperation(
      createRequestControl({
        signal: abortController.signal,
        timeoutMs: null,
      }),
      null,
      () =>
        rejectThen(abortCause, () => {
          abortController.abort("DO_NOT_EXPOSE");
        }),
    );
    assert.deepEqual(aborted, { ok: false, interruption: "aborted" });

    let now = 0;
    mockClock(testContext, () => now);
    mockTimers(testContext);
    const timeoutCause = new Error("timeout dependency failure");
    const timedOut = await runControlledOperation(
      createRequestControl({ timeoutMs: null }),
      10,
      () =>
        rejectThen(timeoutCause, () => {
          now = 10;
        }),
    );
    assert.deepEqual(timedOut, { ok: false, interruption: "timeout" });
  });

  for (const scenario of [
    { name: "overall", overall: 10, operation: 20 },
    { name: "operation", overall: 20, operation: 10 },
  ] as const) {
    void it(`uses the shorter ${scenario.name} deadline`, async (testContext) => {
      let now = 0;
      mockClock(testContext, () => now);
      const timers = mockTimers(testContext);
      const started = deferred<AbortSignal>();
      const pending = deferred<typeof FALLBACK>();

      try {
        const verification = runControlledOperation(
          createRequestControl({ timeoutMs: scenario.overall, startedAt: 0 }),
          scenario.operation,
          (signal) => {
            started.resolve(signal);
            return pending.promise;
          },
        );
        const operationSignal = await requireOperationStart(
          started.promise,
          verification,
        );
        assert.deepEqual(timers.delays, [10]);

        now = 10;
        const callback = timers.callbacks[0];
        assert.ok(callback);
        callback();

        assert.equal(timers.callbacks.length, 1);

        assert.deepEqual(await verification, {
          ok: false,
          interruption: "timeout",
        });
        assert.equal(operationSignal.aborted, true);
      } finally {
        pending.resolve(FALLBACK);
      }
    });
  }

  void it("re-arms deadlines longer than the maximum timer delay", async (testContext) => {
    let now = 0;
    const clockMock = mockClock(testContext, () => now);
    const timers = mockTimers(testContext);
    const started = deferred<AbortSignal>();
    const operation = deferred<typeof FALLBACK>();
    let watchdog: NodeJS.Timeout | undefined;

    try {
      const verification = runControlledOperation(
        createRequestControl({ timeoutMs: null }),
        MAX_TIMER_DELAY_MS + 10,
        (signal) => {
          started.resolve(signal);
          return operation.promise;
        },
      );
      const watchdogFailure = new Promise<never>((_resolve, reject) => {
        watchdog = setRealTimeout(() => {
          reject(new Error("request-control timer verification stalled"));
        }, 10);
      });
      const operationSignal = await Promise.race([
        requireOperationStart(started.promise, verification),
        watchdogFailure,
      ]);

      assert.equal(timers.delays[0], MAX_TIMER_DELAY_MS);
      const firstCallback = timers.callbacks[0];
      assert.ok(firstCallback);
      now = MAX_TIMER_DELAY_MS;
      firstCallback();

      assert.equal(operationSignal.aborted, false);
      assert.equal(timers.delays[1], 10);
      const secondCallback = timers.callbacks[1];
      assert.ok(secondCallback);
      now = MAX_TIMER_DELAY_MS + 10;
      secondCallback();

      assert.equal(timers.callbacks.length, 2);

      assert.deepEqual(await Promise.race([verification, watchdogFailure]), {
        ok: false,
        interruption: "timeout",
      });
      assert.equal(operationSignal.aborted, true);
      assert.deepEqual(timers.cleared, [timers.handles[1]]);
    } finally {
      operation.resolve(FALLBACK);
      if (watchdog !== undefined) clearRealTimeout(watchdog);
      timers.clearTimeoutMock.mock.restore();
      timers.setTimeoutMock.mock.restore();
      clockMock.mock.restore();
    }
  });

  void it("returns timeout at the deferred-start equality boundary", async (testContext) => {
    let now = 0;
    mockClock(testContext, () => now);
    mockTimers(testContext);
    let operationCalls = 0;
    const verification = runControlledOperation(
      createRequestControl({ timeoutMs: null }),
      10,
      () => {
        operationCalls += 1;
        return Promise.resolve("must not run");
      },
    );

    now = 10;

    assert.deepEqual(await verification, {
      ok: false,
      interruption: "timeout",
    });
    assert.equal(operationCalls, 0);
  });

  void it("cleans up when the effective deadline has elapsed", async (testContext) => {
    const controller = new AbortController();
    let now = 0;
    const observed = observeAbortSignal(testContext, controller.signal, () => {
      now = 10;
    });
    mockClock(testContext, () => now);
    let operationCalls = 0;

    const result = await runControlledOperation(
      createRequestControl({
        signal: controller.signal,
        timeoutMs: 10,
        startedAt: 0,
      }),
      null,
      () => {
        operationCalls += 1;
        return Promise.resolve("must not run");
      },
    );

    assert.deepEqual(result, { ok: false, interruption: "timeout" });
    assert.equal(operationCalls, 0);
    assert.deepEqual(observed.registrations, ["abort"]);
    assert.deepEqual(observed.removals, ["abort"]);
  });

  void it("formats abort and timeout errors without causes", () => {
    const aborted = interruptionResult("dns", "DNS verification", "aborted");
    const timedOut = interruptionResult(
      "issuer",
      "Issuer verification",
      "timeout",
    );

    assert.deepEqual(aborted, {
      ok: false,
      error: {
        stage: "dns",
        code: "REQUEST_ABORTED",
        message: "DNS verification was aborted by the caller.",
      },
    });
    assert.deepEqual(timedOut, {
      ok: false,
      error: {
        stage: "issuer",
        code: "REQUEST_TIMEOUT",
        message: "Issuer verification timed out.",
      },
    });
    assert.equal("cause" in aborted.error, false);
    assert.equal("cause" in timedOut.error, false);
  });
});

void it("checks the caller signal even when another listener stops abort propagation", async () => {
  const caller = new AbortController();
  caller.signal.addEventListener("abort", (event) => {
    event.stopImmediatePropagation();
  });
  const result = await runControlledOperation(
    { signal: caller.signal },
    null,
    () => {
      caller.abort();
      return Promise.resolve("completed");
    },
  );
  assert.deepEqual(result, { ok: false, interruption: "aborted" });
});

import { clearTimeout, setTimeout } from "node:timers";

export function boundedDeferred<T>(fallback: T, delayMs: number) {
  let settle!: (value: T) => void;
  let reached = false;
  const promise = new Promise<T>((resolve) => {
    settle = resolve;
  });
  const timer = setTimeout(() => {
    reached = true;
    settle(fallback);
  }, delayMs);

  return {
    promise,
    resolve(value: T): void {
      clearTimeout(timer);
      settle(value);
    },
    fallbackReached(): boolean {
      return reached;
    },
    cleanup(): void {
      clearTimeout(timer);
      settle(fallback);
    },
  };
}

export async function withinWatchdog<T>(
  pending: Promise<T>,
  delayMs: number,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      pending,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error("Fixture watchdog expired"));
        }, delayMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function withinFixtureWatchdogs<T>(
  callbackStarted: Promise<unknown>,
  verifier: Promise<T>,
  delayMs: number,
): Promise<T> {
  const [callbackResult, verifierResult] = await Promise.allSettled([
    withinWatchdog(callbackStarted, delayMs),
    withinWatchdog(verifier, delayMs),
  ]);

  if (callbackResult.status === "rejected") throw callbackResult.reason;
  if (verifierResult.status === "rejected") throw verifierResult.reason;
  return verifierResult.value;
}

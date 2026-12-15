// Keep discovery and mutant runs identical. Override locally to explore or replay.
const seed = Number(process.env["PBT_SEED"] ?? 20261215);
if (!Number.isInteger(seed)) throw new Error("PBT_SEED must be an integer.");

export const propertyParameters = {
  seed,
  numRuns: 1_000,
  ...(process.env["PBT_PATH"] === undefined
    ? {}
    : { path: process.env["PBT_PATH"] }),
};

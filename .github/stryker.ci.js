import config from "../stryker.config.json" with { type: "json" };

export default {
  ...config,
  thresholds: { break: 95 },
};

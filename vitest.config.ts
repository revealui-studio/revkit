import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: [
      "scripts/version-matrix/test/**/*.test.ts",
      "scripts/deterministic-checks/test/**/*.test.ts",
      "scripts/pricing-copy-lint/test/**/*.test.ts",
    ],
    environment: "node",
  },
});

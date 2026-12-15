import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["scripts/version-matrix/test/**/*.test.ts"],
    environment: "node",
  },
});

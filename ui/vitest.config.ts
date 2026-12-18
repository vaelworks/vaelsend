import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const libDir = fileURLToPath(new URL("./src/lib", import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      $lib: libDir,
    },
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
  },
});

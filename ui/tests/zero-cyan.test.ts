import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  cyanColorValueViolations,
  FORBIDDEN_CLASS,
  FORBIDDEN_NAME,
  HSL_LITERAL,
} from "./colorGuard";

const SRC_DIR = fileURLToPath(new URL("../src", import.meta.url));

/** Recursively collects stylesheet, component, and TypeScript sources under `src/`. */
function collectSources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) return collectSources(full);
    return /\.(?:css|svelte|ts)$/.test(entry.name) ? [full] : [];
  });
}

describe("Vael theme color guard", () => {
  it("keeps forbidden hues out of every UI source file", () => {
    const violations: string[] = [];
    for (const file of collectSources(SRC_DIR)) {
      const content = readFileSync(file, "utf8");
      if (FORBIDDEN_NAME.test(content)) violations.push(`${file}: color name`);
      if (FORBIDDEN_CLASS.test(content))
        violations.push(`${file}: utility class`);
      HSL_LITERAL.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = HSL_LITERAL.exec(content)) !== null) {
        const hue = Number.parseFloat(match[1] ?? "");
        if (hue >= 165 && hue <= 205)
          violations.push(`${file}: hsl hue ${hue}`);
      }
      for (const violation of cyanColorValueViolations(content)) {
        violations.push(`${file}: color value ${violation}`);
      }
    }
    expect(violations).toEqual([]);
  });
});

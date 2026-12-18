/** Helpers shared by the theme color guard tests. */

export const FORBIDDEN_NAME =
  /\b(?:aqua|cyan|turquoise|aquamarine|teal|deepskyblue|darkturquoise|lightcyan|paleturquoise)\b/i;
export const FORBIDDEN_CLASS =
  /\b(?:bg|text|border|ring|outline|fill|stroke|from|via|to|accent|decoration|divide|shadow)-(?:cyan|teal|sky)-\d{2,3}\b/;
export const HSL_LITERAL = /hsla?\(\s*(\d+(?:\.\d+)?)[^)]*\)/gi;
export const HEX_LITERAL = /#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b/g;
export const RGB_LITERAL = /rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/gi;

/** Replaces only the scoped xterm theme object property keys with placeholders. */
export function stripThemeKeyExemption(content: string): string {
  return content.replace(
    /^(\s*)(?:brightCyan|cyan)(\s*:\s*"(?:#[0-9a-fA-F]{6})",?\s*)$/gm,
    "$1ansiSlot$2",
  );
}

function hueInForbiddenRange(hue: number): boolean {
  const normalized = ((hue % 360) + 360) % 360;
  return normalized >= 165 && normalized <= 205;
}

function rgbToHsl(r: number, g: number, b: number): [number, number, number] {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const delta = max - min;
  const light = (max + min) / 2;
  if (delta === 0) return [0, 0, light];
  const saturation = delta / (1 - Math.abs(2 * light - 1));
  let hue: number;
  if (max === rn) hue = ((gn - bn) / delta) % 6;
  else if (max === gn) hue = (bn - rn) / delta + 2;
  else hue = (rn - gn) / delta + 4;
  hue *= 60;
  return [hue, saturation, light];
}

/**
 * Finds hex, rgb(), or hsl() color values whose hue falls in the forbidden
 * 165°–205° band with meaningful saturation.
 */
export function cyanColorValueViolations(content: string): string[] {
  const violations: string[] = [];
  HEX_LITERAL.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = HEX_LITERAL.exec(content)) !== null) {
    const raw = match[1] ?? "";
    const expanded =
      raw.length === 3
        ? raw
            .split("")
            .map((part) => `${part}${part}`)
            .join("")
        : raw;
    const r = Number.parseInt(expanded.slice(0, 2), 16);
    const g = Number.parseInt(expanded.slice(2, 4), 16);
    const b = Number.parseInt(expanded.slice(4, 6), 16);
    const [hue, saturation] = rgbToHsl(r, g, b);
    if (saturation > 0.15 && hueInForbiddenRange(hue)) {
      violations.push(`hex #${raw} (hue ${hue.toFixed(1)})`);
    }
  }
  RGB_LITERAL.lastIndex = 0;
  while ((match = RGB_LITERAL.exec(content)) !== null) {
    const r = Number.parseInt(match[1] ?? "0", 10);
    const g = Number.parseInt(match[2] ?? "0", 10);
    const b = Number.parseInt(match[3] ?? "0", 10);
    const [hue, saturation] = rgbToHsl(r, g, b);
    if (saturation > 0.15 && hueInForbiddenRange(hue)) {
      violations.push(`rgb(${r}, ${g}, ${b}) (hue ${hue.toFixed(1)})`);
    }
  }
  HSL_LITERAL.lastIndex = 0;
  while ((match = HSL_LITERAL.exec(content)) !== null) {
    const hue = Number.parseFloat(match[1] ?? "");
    if (hueInForbiddenRange(hue)) {
      violations.push(`hsl hue ${hue}`);
    }
  }
  return violations;
}

/* global console */
/**
 * Externalizes every inline <script> in the production build so the SPA
 * boots under a strict CSP (`script-src 'self'`, no `unsafe-inline`).
 *
 * SvelteKit's adapter-static emits its bootstrap (`kit.init` / `kit.start`)
 * as an inline classic script in `build/index.html`. That script uses
 * `document.currentScript.parentElement`, which still resolves correctly
 * when the code moves to an external `<script src="…">` in the same
 * position. Each extracted block is written to
 * `build/_app/immutable/bootstrap-<sha256[:10]>.js` (served by the
 * immutable-assets location) and replaced with a `<script src>` tag.
 *
 * Plain-JS, dependency-free: runs under VaelJS (`vjs`) or Node.
 * Idempotent — a second run finds no inline scripts and changes nothing.
 */
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const uiDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const indexPath = join(uiDir, "build", "index.html");
const immutableDir = join(uiDir, "build", "_app", "immutable");

let html = readFileSync(indexPath, "utf8");
let externalized = 0;

html = html.replace(
  /<script([^>]*)>([\s\S]*?)<\/script>/g,
  (_match, attrs, code) => {
    if (/\bsrc\s*=/.test(attrs)) return _match;
    const trimmed = String(code).trim();
    if (!trimmed) return _match;
    const hash = createHash("sha256")
      .update(trimmed)
      .digest("hex")
      .slice(0, 10);
    const name = `bootstrap-${hash}.js`;
    writeFileSync(join(immutableDir, name), `${trimmed}\n`);
    externalized += 1;
    const typeAttr = /\btype\s*=\s*"[^"]+"/.exec(attrs)?.[0] ?? "";
    return `<script${typeAttr ? ` ${typeAttr}` : ""} src="/_app/immutable/${name}"></script>`;
  },
);

writeFileSync(indexPath, html);

// SvelteKit's client runtime creates its aria-live announcer with an
// inline `style` attribute, which a strict CSP (`style-src 'self'`)
// blocks. Strip that one attribute from the built chunks; the same
// declarations live in src/app.css under `#svelte-announcer`.
function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else if (entry.name.endsWith(".js")) yield full;
  }
}

let announcerStripped = 0;
for (const file of walk(immutableDir)) {
  const source = readFileSync(file, "utf8");
  const patched = source.replace(
    /(<div id="svelte-announcer"[^>]*?)\s+style="[^"]*"/g,
    "$1",
  );
  if (patched !== source) {
    writeFileSync(file, patched);
    announcerStripped += 1;
  }
}

console.log(
  externalized === 0
    ? "externalize-bootstrap: no inline scripts found (already externalized)"
    : `externalize-bootstrap: externalized ${externalized} inline script(s)`,
);
if (announcerStripped > 0) {
  console.log(
    `externalize-bootstrap: stripped announcer inline style in ${announcerStripped} chunk(s)`,
  );
}

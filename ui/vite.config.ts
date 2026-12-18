import { fileURLToPath } from "node:url";
import { sveltekit } from "@sveltejs/kit/vite";
import adapter from "@sveltejs/adapter-static";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

/**
 * VaelSend admin static SPA. VaelSend owns loopback port 45831 for the
 * dev/preview servers; the production build is a static SPA (`ui/build`,
 * fallback `index.html`) served same-origin by the Rust server so the
 * typed client can call `/v1/admin` without CORS.
 */
export default defineConfig({
  plugins: [
    tailwindcss(),
    sveltekit({
      adapter: adapter({ fallback: "index.html", strict: false }),
      dynamicCompileOptions({ filename }) {
        if (!filename.includes("node_modules")) {
          return { runes: true };
        }
      },
    }),
  ],
  resolve: {
    alias: {
      $lib: fileURLToPath(new URL("./src/lib", import.meta.url)),
    },
  },
  server: {
    host: "127.0.0.1",
    port: 45831,
    strictPort: true,
  },
  preview: {
    host: "127.0.0.1",
    port: 45831,
    strictPort: true,
  },
});

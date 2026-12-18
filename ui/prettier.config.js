export default {
  plugins: ["prettier-plugin-svelte", "prettier-plugin-tailwindcss"],
  overrides: [
    { files: "*.svelte", options: { parser: "svelte" } },
    // VaelJS build scripts under eng/ are plain TS-compatible JS; format
    // them with the typescript parser so the gate covers them.
    { files: "*.vts", options: { parser: "typescript" } },
  ],
};

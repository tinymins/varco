import { readFileSync } from "node:fs";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

// The console is distributed inside the server binary. Keep dependency
// notices in the embedded assets as well as the source distribution.
const notices = ["react", "lucide-react", "tailwindcss"]
  .map((name) => readFileSync(`node_modules/${name}/LICENSE`, "utf8").trim())
  .join("\n\n");

export default defineConfig({
  base: "./",
  plugins: [
    tailwindcss(),
    {
      name: "embedded-console",
      generateBundle(_, bundle) {
        const shared = bundle["components.js"];
        if (shared?.type !== "chunk") {
          this.error("Unexpected assets. Check the embedded routes before publishing.");
        }
        shared.code = `/*!\n${notices}\n*/\n${shared.code}`;
      },
    },
  ],
  build: {
    outDir: "../src/server/admin/ui",
    emptyOutDir: false,
    cssCodeSplit: false,
    rolldownOptions: {
      input: { app: "src/app.tsx", downloads: "src/downloads.tsx" },
      output: {
        entryFileNames: "[name].js",
        chunkFileNames: "[name].js",
        assetFileNames: "style.css",
      },
    },
  },
});

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
export default defineConfig({
  plugins: [react()],
  build: { outDir: "../src/opspilot/dashboard", emptyOutDir: true },
  server: { fs: { allow: [".", "../src/opspilot/environment.js"] } },
});

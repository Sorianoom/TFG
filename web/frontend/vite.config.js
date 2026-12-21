import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Web estática del TFG. En GitHub Pages vive en /TFG/ (VITE_BASE la fija el workflow);
// en local, en la raíz. Lee también ../data, ../backend, scripts/ y Docs/ del repo.
export default defineConfig({
  base: process.env.VITE_BASE || "/",
  plugins: [react()],
  server: {
    port: 5173,
    host: true,
    fs: { allow: ["../../"] },
  },
});

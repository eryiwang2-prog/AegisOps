import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  base: "/agentic-soc/",
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    host: "127.0.0.1",
    strictPort: true,
    proxy: {
      "/api": {
        target: process.env.OMNIBRAIN_API_URL ?? "http://127.0.0.1:8787",
        changeOrigin: false,
      },
    },
  },
});

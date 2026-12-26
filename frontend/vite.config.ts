import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    // xfwd tells the backend who is really asking, so that other computers cannot use its local folder scan.
    proxy: { '/api': { target: process.env.VITE_DEV_API ?? 'http://127.0.0.1:4000', changeOrigin: true, xfwd: true } },
  },
  // exceljs and firebase load on demand, so their size does not affect first paint.
  build: { chunkSizeWarningLimit: 1000 },
});

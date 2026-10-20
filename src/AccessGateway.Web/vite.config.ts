/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Chamadas de API sempre de mesma origem (/api). Em desenvolvimento, o Vite encaminha /api ao backend local;
// em produção quem faz isso é o proxy reverso (etapa posterior).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { '/api': { target: process.env.AGW_API_PROXY ?? 'http://localhost:8080', changeOrigin: false } },
  },
  build: { sourcemap: false },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
  },
});

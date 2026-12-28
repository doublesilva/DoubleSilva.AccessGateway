/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Chamadas sempre de mesma origem. Em desenvolvimento o Vite encaminha: /api/invitations → Admin API (rotas públicas); /api/admin e /bff → BFF.
// Em produção quem faz isso é o proxy reverso (etapa posterior).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api/invitations': { target: process.env.AGW_API_PROXY ?? 'http://localhost:8080', changeOrigin: false },
      '/api': { target: process.env.AGW_BFF_PROXY ?? 'http://localhost:8090', changeOrigin: false },
      '/bff': { target: process.env.AGW_BFF_PROXY ?? 'http://localhost:8090', changeOrigin: false },
    },
  },
  build: { sourcemap: false },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
  },
});

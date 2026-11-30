import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8001',
        changeOrigin: true,
        pathRewrite: {'^/api': ''},
        cookieDomainRewrite: 'localhost:5173',
      },
    },
  },
  build: {
    outDir: 'dist',
    // SECURITE (P1-6) : desactive les sourcemaps en production pour ne pas exposer le code source du frontend.
    sourcemap: false,
  },
  define: {
    // VITE_API_URL est lu depuis frontend/.env (pas de surcharge ici).
    // Le backend accepte l'authentification par header X-API-Key (BNF03),
    // contournant le probleme des cookies cross-origin (SameSite=lax).
  },
});

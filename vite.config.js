import { defineConfig } from 'vite';

export default defineConfig({
  server: {
    proxy: {
      '/api': 'http://localhost:3001'
    },
    // SPA fallback — serve index.html for all non-API routes
    historyApiFallback: true
  },
  appType: 'spa',
});

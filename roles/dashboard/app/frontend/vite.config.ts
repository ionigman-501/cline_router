import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev server proxies /api to the router's LAN dashboard endpoint.
// Adjust the target if you change dashboard_port / lan_ip.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: 'https://192.168.1.1:8443',
        secure: false,
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        // Split heavy vendors so no chunk crosses the 500 kB warning and
        // browsers cache the app bundle independently of library upgrades.
        manualChunks: {
          react: ['react', 'react-dom', 'react-router-dom', '@tanstack/react-query'],
          mantine: [
            '@mantine/core',
            '@mantine/hooks',
            '@mantine/modals',
            '@mantine/notifications',
            '@tabler/icons-react',
          ],
          charts: ['@mantine/charts', 'recharts'],
        },
      },
    },
  },
});

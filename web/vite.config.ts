import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev proxy: the API + SSE run on the Marabou server (default :4000). Keeping
// them same-origin in dev avoids CORS and lets EventSource stream cleanly.
export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        // Split the heavy viewer/graph/markdown vendors into their own chunks so
        // they load in parallel and cache independently of the FindingDetail code.
        manualChunks: {
          codemirror: [
            '@uiw/react-codemirror',
            '@codemirror/view',
            '@codemirror/state',
            '@codemirror/language',
            '@codemirror/lang-javascript',
          ],
          reactflow: ['reactflow'],
          markdown: ['react-markdown', 'remark-gfm'],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.MARABOU_SERVER ?? 'http://127.0.0.1:4000',
        changeOrigin: true,
      },
    },
  },
});

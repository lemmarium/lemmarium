import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  base: process.env.VITE_BASE || './',
  plugins: [react()],
  server: {
    fs: {
      // Allow importing docs/WHITEPAPER.md and skills/*/SKILL.md directly as single sources of truth
      allow: [path.resolve(__dirname, '..')],
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/katex')) return 'katex';
          if (id.includes('node_modules/mermaid')) return 'mermaid';
          if (id.includes('node_modules/marked')) return 'marked';
        },
      },
    },
  },
});

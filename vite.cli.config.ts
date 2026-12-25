import { defineConfig } from 'vite';

export default defineConfig({
  publicDir: false,
  ssr: { noExternal: true },
  build: {
    ssr: 'src/cli/main.ts',
    outDir: 'dist-cli',
    target: 'node22',
    rollupOptions: { output: { entryFileNames: 'main.js', banner: '#!/usr/bin/env node' } },
  },
});

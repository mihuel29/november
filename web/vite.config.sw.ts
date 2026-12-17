import { defineConfig } from 'vite'

// Separate entry graph: the browser must be able to evaluate /sw.js alone.
export default defineConfig({
  publicDir: false,
  build: {
    target: 'es2020',
    emptyOutDir: false,
    rollupOptions: {
      input: 'src/sw.ts',
      output: { format: 'iife', inlineDynamicImports: true, entryFileNames: 'sw.js' },
    },
  },
})

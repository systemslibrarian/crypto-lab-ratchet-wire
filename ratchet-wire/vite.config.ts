/// <reference types="vitest/config" />
import { defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

export default defineConfig({
  base: '/crypto-lab-ratchet-wire/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'ratchet-wire-python-kit.zip', prefix: 'ratchet-wire-python-kit' })
  ],
  server: {
    port: 5173,
    strictPort: true
  },
  build: {
    outDir: 'dist',
    minify: true,
    sourcemap: true
  },
  test: {
    // Unit/integration tests only. Playwright specs live in e2e/ and are run by
    // `npm run test:e2e`, not Vitest.
    include: ['src/**/*.test.ts']
  }
})

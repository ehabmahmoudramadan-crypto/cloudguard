import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Served from https://ehabmahmoudramadan-crypto.github.io/cloudguard/
export default defineConfig({
  base: '/cloudguard/',
  plugins: [react()],
  build: { outDir: 'docs', sourcemap: false },
  test: { environment: 'node', include: ['tests/**/*.test.ts'] },
})

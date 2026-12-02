import { defineConfig } from 'vite';

// Local assets only. No React/Babel plugin, project-selected config, or remote fonts.
//
// Static feature chunks follow the source dependency layers rather than an
// arbitrary filename split:
//   entry -> feature-pages -> feature-components -> feature-runtime -> vendor
// No layer imports its parent, so the generated chunk graph stays acyclic.
// Both real async-only modules (the browser-preview fallback and the guided
// configuration editor) keep their own chunks and are never folded into the
// static component/runtime closure.
const FEATURE_CHUNKS = [
  ['feature-guided-configuration', /\/src\/components\/(?:GuidedConfigurationFields\.tsx|guidedConfiguration\.css)$/],
  ['feature-store-console', /\/src\/(?:pages\/StoreConsole\.tsx|storeConsole\/|components\/store-console\/)/],
  ['feature-pages', /\/src\/pages\//],
  ['feature-components', /\/src\/components\//],
  ['feature-runtime', /\/src\/perf\/perfMetrics\.ts$/],
  ['feature-runtime', /\/src\/[^/]+\.(?:ts|tsx)$/],
];

function packageChunk(id) {
  const normalized = id.replaceAll('\\', '/');
  const marker = '/node_modules/';
  const at = normalized.lastIndexOf(marker);
  if (at < 0) return undefined;
  const packagePath = normalized.slice(at + marker.length);
  const packageName = packagePath.startsWith('@')
    ? packagePath.split('/').slice(0, 2).join('/')
    : packagePath.split('/')[0];
  if (packageName === 'react' || packageName === 'react-dom' || packageName === 'scheduler') return 'vendor-react';
  if (packageName === '@tauri-apps/api') return 'vendor-tauri';
  return undefined;
}

export function manualChunkFor(id) {
  const normalized = id.replaceAll('\\', '/');
  const vendor = packageChunk(normalized);
  if (vendor) return vendor;
  if (!normalized.includes('/src/')) return undefined;
  // The shell owns the static import graph and stays in the entry chunk.
  if (/\/src\/(?:main|App)\.tsx$/.test(normalized)) return undefined;
  // Preview is only reached through api.ts's compile-time dynamic import.
  // Leaving it unassigned lets Rollup create the lazy chunk only when enabled.
  if (/\/src\/preview\.ts$/.test(normalized)) return undefined;
  for (const [name, pattern] of FEATURE_CHUNKS) {
    if (pattern.test(normalized)) return name;
  }
  return undefined;
}

export default defineConfig({
  clearScreen: false,
  envDir: false,
  envPrefix: 'VITE_MRK_',
  publicDir: false,
  esbuild: { jsx: 'automatic' },
  css: { postcss: { plugins: [] } },
  server: {
    host: '127.0.0.1',
    port: 1420,
    strictPort: true,
    fs: { strict: true },
  },
  build: {
    target: ['es2022', 'chrome110', 'safari16'],
    outDir: 'dist',
    emptyOutDir: false,
    sourcemap: false,
    reportCompressedSize: false,
    rollupOptions: {
      output: {
        manualChunks: manualChunkFor,
      },
    },
  },
});

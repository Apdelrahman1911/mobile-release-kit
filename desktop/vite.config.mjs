import { defineConfig } from 'vite';

// Local assets only. No React/Babel plugin, project-selected config, or remote fonts.
const FEATURE_CHUNKS = [
  ['feature-guided-configuration', /\/src\/components\/(?:GuidedConfigurationFields\.tsx|guidedConfiguration\.css)$/],
  ['feature-store-console', /\/src\/(?:pages\/StoreConsole\.tsx|storeConsole\/|components\/store-console\/)/],
  ['feature-ui', /\/src\/ui\//],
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
  if (normalized === '\0vite/preload-helper.js') return 'preload';
  if (normalized === '\0commonjsHelpers.js') return 'vendor-react';
  if (!normalized.includes('/src/')) return undefined;
  // The shell owns the static import graph and stays in the entry chunk.
  if (/\/src\/(?:main\.tsx|App\.tsx|api\.ts)$/.test(normalized)) return undefined;
  // Preview is only reached through api.ts's compile-time dynamic import.
  // Leaving it unassigned lets Rollup create the lazy chunk only when enabled.
  if (/\/src\/preview\.ts$/.test(normalized)) return undefined;
  for (const [name, pattern] of FEATURE_CHUNKS) {
    if (pattern.test(normalized)) return name;
  }
  return undefined;
}

// Each group takes its static prerequisites within the same layer. Shared modules
// stay with the earliest consumer, so later domains can only import earlier ones.
const DOMAIN_GROUPS = {
  'feature-runtime': [
    ['configuration', /^(config|guided|draft|credential|asset|savedText)/i],
    ['android', /^(android|offline)/i],
    ['apple', /^(apple|ios)/i],
    ['artifacts', /^(artifact|candidate|local)/i],
    ['git', /^git(?!hub)/i],
    ['github-protocols', /^github.*Protocol/i],
    ['github', /^github/i],
    ['metadata', /^(metadata|releaseVersion|version)/i],
    ['tools', /^(tool|environment|installation)/i],
    ['agents', /^agent/i],
  ],
  'feature-components': [
    ['shared', /^(Common|Fields|Icon)\.tsx$/],
    ['build', /^(android|apple|ios|tool|offline|artifact|local)/i],
    ['git', /^git/i],
    ['configuration', /^(config|guided|draft|credential|asset|metadata|version)/i],
  ],
};

function chunkAssignments(graph) {
  const layers = new Map(Array.from(graph.getModuleIds(), id => [id, manualChunkFor(id)]));
  const assignments = new Map();
  for (const [layer, groups] of Object.entries(DOMAIN_GROUPS)) {
    function claim(id, chunk) {
      if (layers.get(id) !== layer || assignments.has(id)) return;
      assignments.set(id, chunk);
      for (const dependency of graph.getModuleInfo(id).importedIds) claim(dependency, chunk);
    }
    for (const [group, pattern] of groups) {
      for (const [id, moduleLayer] of layers) {
        if (moduleLayer === layer && pattern.test(id.split('/').pop())) claim(id, layer + '-' + group);
      }
    }
  }
  return new Map([...layers, ...assignments]);
}

function domainChunks() {
  const builds = new WeakMap();
  return (id, graph) => {
    if (!builds.has(graph)) builds.set(graph, chunkAssignments(graph));
    return builds.get(graph).get(id);
  };
}

// Store Console consumes synchronous invoker factories in both modes. Resolve
// the static import before Rollup loads synthetic store records in native builds.
function excludeStoreFixtures() {
  const unavailable = '\0native-store-preview-unavailable';
  return {
    name: 'exclude-store-preview-fixtures',
    enforce: 'pre',
    apply: 'build',
    resolveId(source) {
      if (source === '../storeConsole/previewFixtures.ts') return unavailable;
    },
    load(id) {
      if (id === unavailable) return `
        function unavailable() { throw new Error('Store preview requires a browser preview build'); }
        export { unavailable as createPreviewAscInvoker, unavailable as createPreviewPlayInvoke };
      `;
    },
  };
}

export default defineConfig(() => ({
  plugins: process.env.VITE_MRK_BROWSER_PREVIEW === '1' ? [] : [excludeStoreFixtures()],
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
    // Vite clears this in-project directory on each build, including old preview assets.
    outDir: 'dist',
    sourcemap: false,
    reportCompressedSize: false,
    rollupOptions: {
      output: {
        manualChunks: domainChunks(),
      },
    },
  },
}));

import assert from 'node:assert/strict';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const root = fileURLToPath(new URL('../', import.meta.url));

function assertAcyclic(chunks) {
  const checked = new Set();
  const visiting = new Set();
  function visit(fileName) {
    assert.ok(!visiting.has(fileName), [...visiting, fileName].join(' -> '));
    if (checked.has(fileName)) return;
    visiting.add(fileName);
    const chunk = chunks.get(fileName);
    for (const dependency of [...chunk.imports, ...chunk.dynamicImports]) visit(dependency);
    visiting.delete(fileName);
    checked.add(fileName);
  }
  for (const name of chunks.keys()) visit(name);
}

for (const preview of [false, true]) {
  test(`production chunks in ${preview ? 'preview' : 'native'} mode`, async () => {
    const original = process.env.VITE_MRK_BROWSER_PREVIEW;
    try {
      if (preview) process.env.VITE_MRK_BROWSER_PREVIEW = '1';
      else delete process.env.VITE_MRK_BROWSER_PREVIEW;
      const { output } = await build({ root, logLevel: 'warn', build: { write: false } });
      const chunks = new Map();
      const modules = [];
      for (const asset of output) {
        if (asset.type === 'chunk') {
          assert.ok(Buffer.byteLength(asset.code) < 500_000, asset.fileName);
          modules.push(...asset.moduleIds);
          chunks.set(asset.fileName, asset);
        } else if (asset.fileName.endsWith('.css')) {
          assert.ok(Buffer.byteLength(asset.source) < 500_000, asset.fileName);
        }
      }
      assertAcyclic(chunks);
      for (const path of ['/src/preview.ts', '/src/storeConsole/previewFixtures.ts']) {
        assert.equal(modules.some(id => id.endsWith(path)), preview, path);
      }
    } finally {
      if (original === undefined) delete process.env.VITE_MRK_BROWSER_PREVIEW;
      else process.env.VITE_MRK_BROWSER_PREVIEW = original;
    }
  });
}

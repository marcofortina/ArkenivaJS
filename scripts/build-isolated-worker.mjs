// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve, relative, isAbsolute, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, stop } from 'esbuild-wasm';

const root = fileURLToPath(new URL('../', import.meta.url));
const components = new Set(['data-xml', 'security-saml']);

/** Tree-shake first-party worker code without embedding native dependencies. */
export async function compileIsolatedWorker(component) {
  assert.ok(components.has(component), 'An isolated worker component is required');
  const packageRoot = resolve(root, 'packages', component);
  const result = await build({
    absWorkingDir: root,
    entryPoints: [resolve(packageRoot, 'src/worker.ts')],
    outfile: resolve(packageRoot, 'dist/worker.js'),
    bundle: true,
    treeShaking: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    sourcemap: true,
    sourcesContent: false,
    legalComments: 'eof',
    metafile: true,
    write: false,
    banner: {
      js: '// SPDX-License-Identifier: AGPL-3.0-or-later\n// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>',
    },
    plugins: [
      {
        name: 'retain-native-worker-dependencies',
        setup(plugin) {
          plugin.onResolve({ filter: /^[^./]/ }, (args) => {
            // Resolve the existing public ESM entry, then retain only used core code.
            if (args.path === '@arkenivajs/core') return;
            assert.ok(
              !args.path.startsWith('@arkenivajs/'),
              'Isolated workers must not load other framework entry points',
            );
            return { path: args.path, external: true };
          });
        },
      },
    ],
  });
  for (const output of Object.values(result.metafile.outputs)) {
    for (const [input, retained] of Object.entries(output.inputs)) {
      if (retained.bytesInOutput === 0) continue;
      const location = relative(resolve(root, 'packages'), resolve(root, input));
      assert.ok(
        !isAbsolute(location) && location !== '..' && !location.startsWith('..' + sep),
        'Isolated worker bundles must contain only first-party code',
      );
    }
    for (const dependency of output.imports)
      assert.ok(
        dependency.external && !dependency.path.startsWith('@arkenivajs/'),
        'Isolated worker imports must retain only native dependencies',
      );
  }
  return result;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await compileIsolatedWorker(process.argv[2]);
    for (const output of result.outputFiles) await writeFile(output.path, output.contents);
  } finally {
    stop();
  }
}

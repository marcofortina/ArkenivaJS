// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Worker } from 'node:worker_threads';
import { stop } from 'esbuild-wasm';
import { compileIsolatedWorker } from '../build-isolated-worker.mjs';

after(() => stop());

test('Worker compilation rejects components outside its explicit build scope', async () => {
  for (const component of [undefined, '../core', 'core', 'security-ldap'])
    await assert.rejects(compileIsolatedWorker(component), /isolated worker component/);
});

for (const component of ['data-xml', 'security-saml']) {
  test(`${component} retains native dependencies without loading the core application graph`, async () => {
    const result = await compileIsolatedWorker(component);
    const metadata = JSON.parse(
      await readFile(new URL(`../../packages/${component}/package.json`, import.meta.url)),
    );
    for (const output of Object.values(result.metafile.outputs)) {
      const retained = Object.entries(output.inputs)
        .filter(([, value]) => value.bytesInOutput > 0)
        .map(([path]) => path);
      if (retained.length === 0) continue;
      assert.ok(retained.includes('packages/core/dist/errors.js'));
      assert.ok(!retained.some((path) => /(?:node_modules|application|support)\//.test(path)));
      assert.ok(!retained.includes('packages/core/dist/application.js'));
      assert.ok(!retained.includes('packages/core/dist/support.js'));
      for (const dependency of output.imports) {
        assert.equal(dependency.external, true);
        assert.ok(
          dependency.path.startsWith('node:') ||
            Object.keys(metadata.dependencies).some(
              (name) => dependency.path === name || dependency.path.startsWith(name + '/'),
            ),
        );
        assert.ok(!dependency.path.startsWith('@arkenivajs/'));
        assert.notEqual(dependency.path, 'ajv');
      }
    }
    for (const output of result.outputFiles)
      assert.deepEqual(await readFile(output.path), Buffer.from(output.contents));
  });

  test(`${component} rejects malformed worker input and physically exits without diagnostics`, async () => {
    const result = await new Promise((resolve, reject) => {
      const worker = new Worker(
        new URL(`../../packages/${component}/dist/worker.js`, import.meta.url),
        {
          workerData: null,
          execArgv: [],
          env: { NODE_ENV: 'production' },
          stdout: true,
          stderr: true,
          resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 16 },
        },
      );
      const messages = [];
      let diagnostics = 0;
      worker.stdout.on('data', (data) => (diagnostics += data.length));
      worker.stderr.on('data', (data) => (diagnostics += data.length));
      worker.on('message', (message) => messages.push(message));
      worker.once('error', reject);
      worker.once('exit', (code) => resolve({ code, messages, diagnostics }));
    });
    assert.deepEqual(result, {
      code: 0,
      messages:
        component === 'data-xml'
          ? [{ error: 'EK_XML_SECURITY' }]
          : [{ ok: false, code: 'EK_SAML_ASSERTION' }],
      diagnostics: 0,
    });
  });
}

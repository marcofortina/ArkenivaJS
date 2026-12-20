// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

assert.equal(process.argv.length, 2, 'The SAML coverage entrypoint accepts no overrides');
const root = fileURLToPath(new URL('../', import.meta.url)),
  source = 'packages/security-saml/test/unit/',
  compiled = 'packages/security-saml/dist-test/unit/';

/** Require every authored unit suite and its compiled counterpart without excluding security files. */
function collect(directory, suffix) {
  return readdirSync(new URL('../' + directory, import.meta.url), { withFileTypes: true })
    .flatMap((entry) => {
      if (entry.isDirectory()) return collect(directory + entry.name + '/', suffix);
      if (!entry.name.endsWith(suffix)) return [];
      assert.ok(entry.isFile(), 'SAML test suites must be regular files');
      return [directory + entry.name];
    })
    .sort();
}
const authored = collect(source, '.unit.test.ts'),
  files = collect(compiled, '.unit.test.js');
assert.ok(authored.length > 0, 'SAML security tests must be present before coverage');
assert.deepEqual(
  files,
  authored.map((file) => compiled + file.slice(source.length, -3) + '.js'),
  'Build every current SAML unit suite and remove stale compiled suites before coverage',
);
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/security-saml/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments('saml-coverage', true),
    ...files,
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

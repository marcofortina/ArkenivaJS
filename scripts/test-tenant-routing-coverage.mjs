// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
assert.ok(process.env.ARKENIVA_POSTGRES_URL, 'A disposable PostgreSQL endpoint is required');
assert.equal(process.env.ARKENIVA_TENANT_FILE_DISPOSABLE, '1');
assert.match(
  process.env.ARKENIVA_TENANT_FILE_ROOT ?? '',
  /^\/run\/arkenivajs-tenant-file-[a-z0-9-]+$/,
);

const directory = fileURLToPath(new URL('../', import.meta.url));
const files = [];
for (const suite of ['unit', 'contract', 'integration']) {
  const location = new URL(`../packages/tenant-routing/dist-test/${suite}/`, import.meta.url);
  const names = (await readdir(location)).filter((name) => name.endsWith('.test.js')).sort();
  if (names.length === 0) throw new Error(`No tenant routing ${suite} tests were built`);
  files.push(...names.map((name) => fileURLToPath(new URL(name, location))));
}
files.push(
  fileURLToPath(new URL('../scripts/test/tenant-routing-catalog.test.mjs', import.meta.url)),
  fileURLToPath(new URL('../examples/tenant-routing/dist-test/example.test.js', import.meta.url)),
);

// Keep SQL, production file admission and child-process CLI coverage in one native run.
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=2',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/tenant-routing/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments('tenant-routing-security-coverage', true),
    ...files,
  ],
  { cwd: directory, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

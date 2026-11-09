// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const targets = new Map([
  ['security-apikey', 'api-key'],
  ['security-sessions', 'sessions'],
  ['security-password', 'password'],
]);
const name = process.argv[2];
assert.ok(
  process.argv.length === 3 && targets.has(name),
  'Select exactly one supported durable credential coverage target',
);
assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'Credential coverage requires an explicitly disposable PostgreSQL fixture',
);
assert.ok(process.env.DATABASE_URL, 'Credential coverage requires DATABASE_URL');
const root = fileURLToPath(new URL('../', import.meta.url));
const unit = 'packages/' + name + '/dist-test/unit/';
const files = readdirSync(new URL('../' + unit, import.meta.url))
  .filter((entry) => entry.endsWith('.unit.test.js'))
  .sort();
assert.ok(files.length > 0, 'Credential tests must be built before coverage');
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/' + name + '/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments(name + '-coverage', true),
    ...files.map((file) => unit + file),
    'examples/postgres/dist-test/integration/security-state.integration.test.js',
    'examples/postgres/dist-test/integration/' + targets.get(name) + '.integration.test.js',
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

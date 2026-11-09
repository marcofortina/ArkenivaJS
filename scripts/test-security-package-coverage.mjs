// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const name = process.argv[2];
assert.ok(
  process.argv.length === 3 && ['security-crypto', 'security-x509'].includes(name),
  'Select exactly one supported cryptography or X.509 coverage target',
);
const root = fileURLToPath(new URL('../', import.meta.url));
const unit = 'packages/' + name + '/dist-test/unit/';
const files = readdirSync(new URL('../' + unit, import.meta.url))
  .filter((entry) => entry.endsWith('.unit.test.js'))
  .sort();
assert.ok(files.length > 0, 'Security tests must be built before coverage');
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/' + name + '/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments(name + '-coverage', true),
    ...files.map((file) => unit + file),
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

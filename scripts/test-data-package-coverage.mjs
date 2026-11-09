// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const targets = [
  'data-identifiers',
  'data-validation',
  'dns',
  'data-time',
  'data-barcodes',
  'data-compression',
  'data-csv',
  'data-json',
];
const name = process.argv[2];
assert.ok(
  process.argv.length === 3 && targets.includes(name),
  'Select exactly one supported data or DNS coverage target',
);
const root = fileURLToPath(new URL('../', import.meta.url));
function tests(directory) {
  return readdirSync(new URL('../' + directory, import.meta.url), { withFileTypes: true })
    .flatMap((entry) =>
      entry.isDirectory() ? tests(directory + '/' + entry.name) : [directory + '/' + entry.name],
    )
    .filter((file) => /\.(?:unit|contract|property)\.test\.js$/.test(file));
}
const files = tests('packages/' + name + '/dist-test').sort();
assert.ok(files.length > 0, 'Data tests must be built before coverage');
if (name === 'dns')
  files.push('examples/dns/dist-test/dns.test.js', 'examples/dns/dist-test/observation.test.js');
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/' + name + '/dist/*.js',
    '--test-coverage-lines=85',
    '--test-coverage-branches=85',
    ...testReportArguments(name + '-coverage', true),
    ...files,
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

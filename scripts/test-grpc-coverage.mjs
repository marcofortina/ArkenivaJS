// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const directory = 'packages/grpc/dist-test/unit/';
const names = readdirSync(new URL('../' + directory, import.meta.url))
  .filter((name) => name.endsWith('.unit.test.js'))
  .sort();
assert.ok(names.length > 0, 'Build the gRPC package and example before checking coverage');
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/grpc/dist/*.js',
    '--test-coverage-lines=85',
    '--test-coverage-branches=85',
    ...testReportArguments('grpc-coverage', true),
    ...names.map((name) => directory + name),
    'examples/grpc/dist-test/grpc.test.js',
    'scripts/test/grpc-boundaries.test.mjs',
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

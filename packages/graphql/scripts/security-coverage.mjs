// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { testReportArguments } from '../../../scripts/test-reports.mjs';

const workspace = fileURLToPath(new URL('../../../', import.meta.url));
process.chdir(workspace);

function compiledTests(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? compiledTests(path) : [path];
  });
}

const files = compiledTests('packages/graphql/dist-test')
  .filter((path) => /\.(?:unit|contract|property)\.test\.js$/.test(path))
  .sort();
assert.ok(files.length > 0, 'Build the GraphQL test suites before checking security coverage');

// Package-local thresholds prevent unrelated packages from hiding GraphQL regressions.
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=4',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/graphql/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments('graphql-security-coverage', true),
    ...files,
  ],
  { stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

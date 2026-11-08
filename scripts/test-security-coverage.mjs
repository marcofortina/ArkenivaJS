// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const directory = fileURLToPath(new URL('../packages/security/', import.meta.url));
const files = [];
for (const suite of ['unit', 'contract']) {
  const location = new URL(`../packages/security/dist-test/test/${suite}/`, import.meta.url);
  const names = (await readdir(location)).filter((name) => name.endsWith('.test.js')).sort();
  if (names.length === 0) throw new Error(`No shared security ${suite} tests were built`);
  files.push(...names.map((name) => fileURLToPath(new URL(name, location))));
}

// Isolate the assurance target so other packages cannot conceal uncovered branches.
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--experimental-test-coverage',
    '--test-coverage-include=dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments('security-coverage', true),
    ...files,
  ],
  { cwd: directory, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

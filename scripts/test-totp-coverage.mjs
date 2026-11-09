// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'TOTP coverage requires an explicitly disposable PostgreSQL fixture',
);
assert.ok(process.env.DATABASE_URL, 'TOTP coverage requires DATABASE_URL');
const unit = 'packages/security-totp/dist-test/unit/';
const names = readdirSync(new URL('../' + unit, import.meta.url))
  .filter((name) => name.endsWith('.unit.test.js'))
  .sort();
assert.ok(names.length > 0, 'TOTP unit tests must be built before coverage');
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/security-totp/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments('totp-coverage', true),
    ...names.map((name) => unit + name),
    'examples/postgres/dist-test/integration/totp-state.integration.test.js',
    'examples/postgres/dist-test/integration/totp-service.integration.test.js',
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

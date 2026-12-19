// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync, lstatSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'WebAuthn coverage requires an explicitly disposable PostgreSQL fixture',
);
assert.ok(process.env.DATABASE_URL, 'WebAuthn coverage requires DATABASE_URL');
assert.equal(
  process.env.ARKENIVA_WEBAUTHN_BROWSER_DISPOSABLE,
  '1',
  'WebAuthn coverage requires an explicitly disposable browser fixture',
);
assert.ok(
  process.env.ARKENIVA_WEBAUTHN_BROWSER_URL,
  'WebAuthn coverage requires an explicit browser endpoint',
);
const unit = 'packages/security-webauthn/dist-test/unit/';
const names = readdirSync(new URL('../' + unit, import.meta.url))
  .filter((name) => name.endsWith('.unit.test.js'))
  .sort();
assert.ok(names.length > 0, 'WebAuthn unit tests must be built before coverage');
const files = [
  ...names.map((name) => unit + name),
  'examples/postgres/dist-test/integration/webauthn-state.integration.test.js',
  'examples/postgres/dist-test/integration/webauthn-algorithms.integration.test.js',
  'examples/postgres/dist-test/browser/webauthn.browser.test.js',
];
for (const file of files)
  assert.ok(
    lstatSync(new URL('../' + file, import.meta.url)).isFile(),
    'Missing WebAuthn test: ' + file,
  );
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/security-webauthn/dist/*.js',
    '--test-coverage-lines=95',
    '--test-coverage-branches=95',
    ...testReportArguments('webauthn-coverage', true),
    ...files,
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

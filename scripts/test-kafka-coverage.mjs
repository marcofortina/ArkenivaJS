// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync, lstatSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

assert.equal(process.env.ARKENIVA_KAFKA_DISPOSABLE, '1');
assert.equal(process.env.ARKENIVA_KAFKA_CONTROL, '1');
assert.ok(process.env.ARKENIVA_KAFKA_SECRETS, 'An owned TLS/SASL fixture is required');
const root = fileURLToPath(new URL('../', import.meta.url));
const files = [];
for (const suite of ['unit', 'integration']) {
  const directory = `packages/messaging-kafka/dist-test/${suite}/`;
  const names = readdirSync(new URL('../' + directory, import.meta.url))
    .filter((name) => name.endsWith('.test.js'))
    .sort();
  assert.ok(names.length > 0, `Build the Kafka ${suite} tests before checking coverage`);
  files.push(...names.map((name) => directory + name));
}
files.push(
  'examples/kafka/dist-test/kafka.test.js',
  'examples/kafka/dist-test/kafka.integration.js',
  'scripts/test/kafka-boundaries.integration.mjs',
);
for (const file of files)
  assert.ok(
    lstatSync(new URL('../' + file, import.meta.url)).isFile(),
    'Missing Kafka test: ' + file,
  );
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/messaging-kafka/dist/*.js',
    '--test-coverage-lines=85',
    '--test-coverage-branches=85',
    ...testReportArguments('kafka-coverage', true),
    ...files,
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

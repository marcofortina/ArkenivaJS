// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdirSync, lstatSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { testReportArguments } from './test-reports.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
assert.equal(process.env.ARKENIVA_XML_NS_ACTIVE, '1', 'Use the owned XML namespace fixture');
function collect(directory, suffixes) {
  return readdirSync(new URL('../' + directory, import.meta.url), { withFileTypes: true })
    .flatMap((entry) =>
      entry.isDirectory()
        ? collect(directory + entry.name + '/', suffixes)
        : suffixes.some((suffix) => entry.name.endsWith(suffix))
          ? [directory + entry.name]
          : [],
    )
    .sort();
}
const unitSuffixes = [
  '.unit.test.js',
  '.contract.test.js',
  '.property.test.js',
  '.integration.test.js',
];
const consumerSuffixes = ['.test.js', '.integration.js'];
const unit = collect('packages/data-xml/dist-test/', unitSuffixes);
const consumers = collect('examples/xml/dist-test/', consumerSuffixes);
assert.ok(unit.length > 0 && consumers.length > 0, 'Build the XML package and example first');
for (const [files, suffixes] of [
  [unit, ['.unit.test.js', '.integration.test.js']],
  [consumers, consumerSuffixes],
])
  for (const suffix of suffixes)
    assert.ok(
      files.some((file) => file.endsWith(suffix)),
      'Missing required XML test suite: ' + suffix,
    );
for (const file of [...unit, ...consumers])
  assert.ok(
    lstatSync(new URL('../' + file, import.meta.url)).isFile(),
    'Missing XML test: ' + file,
  );
const result = spawnSync(
  process.execPath,
  [
    '--test',
    '--test-concurrency=1',
    '--experimental-test-coverage',
    '--test-coverage-include=packages/data-xml/dist/*.js',
    '--test-coverage-lines=85',
    '--test-coverage-branches=85',
    ...testReportArguments('xml-coverage', true),
    ...unit,
    ...consumers,
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exitCode = result.status ?? 1;

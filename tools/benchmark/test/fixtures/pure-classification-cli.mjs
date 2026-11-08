// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Server } from 'node:http';
import { join, isAbsolute } from 'node:path';
import { writeFile } from 'node:fs/promises';
import { runPureComparison } from '../../pure-comparison.mjs';

const [operation, output, retirementDirectory, failure = 'none'] = process.argv.slice(2);
assert.ok(
  ['--verify', '--smoke'].includes(operation) &&
    isAbsolute(output) &&
    isAbsolute(retirementDirectory),
);
assert.ok(['none', 'callback', 'privacy', 'capacity'].includes(failure));
const fixture = { marker: randomUUID(), retirementDirectory, failure };
const original = Server.prototype.emit,
  statuses = [];
// Passively retain actual collector responses without reading or changing exporter payloads.
Server.prototype.emit = function (name, ...args) {
  if (name === 'request' && ['/v1/metrics', '/v1/traces'].includes(args[0]?.url)) {
    const response = args[1];
    response.once('finish', () => {
      assert.ok(statuses.length < 128);
      statuses.push(response.statusCode);
    });
  }
  return Reflect.apply(original, this, [name, ...args]);
};
let accepted = false;
try {
  await runPureComparison(
    {
      scenarioId: 'pure-classification-callback-correctness',
      worker: new URL('./pure-classification-worker.mjs', import.meta.url),
      fixture,
      privacyValues: [fixture.marker],
      privacyField: 'inputOccurrences',
      inputs: { correctnessOnly: true },
      observationCoverage:
        'Actual isolated callbacks, resource collection, real SDK export and independent close receipts',
      limitations: 'Synthetic test fixture only; no performance or release acceptance',
    },
    [operation, output],
  );
  accepted = true;
} catch {
  process.exitCode = 1;
} finally {
  Server.prototype.emit = original;
  await writeFile(
    join(retirementDirectory, 'collector.json'),
    JSON.stringify({ accepted, statuses }) + '\n',
    { flag: 'wx', mode: 0o600 },
  );
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  certificatePlan,
  certificateOperations,
  certificateExpectedTrustChecks,
} from '../x509-selection.mjs';

const args = (operation = 'parse') => [
  '--sustained-smoke',
  '--operation',
  operation,
  '--rate',
  '5',
  '--batch',
  '1',
  '--output',
  '/private/certificate-window',
];

test('Certificate selections preserve legacy smoke and require a declared single-call window', () => {
  assert.deepEqual(certificatePlan(['--smoke', '/private/legacy']), { output: '/private/legacy' });
  for (const operation of certificateOperations) {
    const selected = certificatePlan(args(operation));
    assert.equal(selected.sustained.operation, operation);
    assert.equal(selected.sustained.batchSize, 1);
    assert.equal(selected.sustained.warmupSeconds, 1);
    assert.equal(selected.sustained.steadySeconds, 2);
  }
  const full = args();
  full[0] = '--sustained-measure';
  assert.equal(certificatePlan(full).sustained.warmupSeconds, 60);
  assert.equal(certificatePlan(full).sustained.steadySeconds, 180);
  for (const invalid of [
    args('unknown'),
    args().map((v, i) => (i === 6 ? '2' : v)),
    ['--full', '/private/certificates'],
    args().slice(0, -1),
  ])
    assert.throws(() => certificatePlan(invalid));
});

test('Only chain inspection requires actual trust-provider calls, including preflight and both windows', () => {
  for (const operation of certificateOperations) {
    assert.equal(
      certificateExpectedTrustChecks(operation, 15),
      operation === 'inspectChain' ? 20 : 0,
    );
    assert.equal(
      certificateExpectedTrustChecks(operation, 4800),
      operation === 'inspectChain' ? 4805 : 0,
    );
  }
  for (const count of [-1, 4801, 1.5, NaN, '15'])
    assert.throws(() => certificateExpectedTrustChecks('inspectChain', count));
  assert.throws(() => certificateExpectedTrustChecks('unknown', 15));
});

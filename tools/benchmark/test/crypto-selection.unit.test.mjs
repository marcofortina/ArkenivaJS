// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cryptoPlan, cryptoOperations, cryptoExpectedProviderReads } from '../crypto-selection.mjs';

const args = (operation = 'hmac') => [
  '--sustained-smoke',
  '--operation',
  operation,
  '--rate',
  '5',
  '--batch',
  '1',
  '--output',
  '/private/crypto-window',
];

test('Crypto selections preserve legacy diagnostics and require one declared operation per offer', () => {
  assert.deepEqual(cryptoPlan(['--smoke', '/private/legacy']), {
    output: '/private/legacy',
    profiling: false,
  });
  assert.deepEqual(cryptoPlan(['--profile-standard', '/private/diagnostic']), {
    output: '/private/diagnostic',
    profiling: true,
  });
  for (const operation of cryptoOperations) {
    const plan = cryptoPlan(args(operation));
    assert.equal(plan.profiling, false);
    assert.equal(plan.sustained.operation, operation);
    assert.equal(plan.sustained.batchSize, 1);
    assert.equal(plan.sustained.measured, false);
    assert.equal(plan.sustained.warmupSeconds, 1);
    assert.equal(plan.sustained.steadySeconds, 2);
  }
  const full = args();
  full[0] = '--sustained-measure';
  assert.equal(cryptoPlan(full).sustained.warmupSeconds, 60);
  assert.equal(cryptoPlan(full).sustained.steadySeconds, 180);
});

test('Crypto selections reject unknown algorithms, multiple calls and malformed loads before allocation', () => {
  for (const invalid of [
    args('unknown'),
    args().map((value, index) => (index === 6 ? '2' : value)),
    args().map((value, index) => (index === 4 ? '05' : value)),
    args().map((value, index) => (index === 8 ? 'relative' : value)),
    ['--full', '/private/crypto'],
    args().slice(0, -1),
  ])
    assert.throws(() => cryptoPlan(invalid));
});

test('Expected provider reads distinguish public verification, private operations and framework startup', () => {
  for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']) {
    const startup = mode === 'BASELINE' ? 0 : 4;
    for (const operation of cryptoOperations) {
      const publicOnly = ['verifyEd25519', 'verifyP256'].includes(operation);
      assert.equal(
        cryptoExpectedProviderReads(mode, operation, 15),
        startup + (publicOnly ? 0 : 20),
      );
      assert.equal(
        cryptoExpectedProviderReads(mode, operation, 4800),
        startup + (publicOnly ? 0 : 4805),
      );
    }
  }
  for (const count of [-1, 4801, 1.5, NaN, '15'])
    assert.throws(() => cryptoExpectedProviderReads('BASELINE', 'hmac', count));
  assert.throws(() => cryptoExpectedProviderReads('unknown', 'hmac', 15));
  assert.throws(() => cryptoExpectedProviderReads('BASELINE', 'unknown', 15));
});

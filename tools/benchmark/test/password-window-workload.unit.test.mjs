// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { nativePassword } from '../password-workload.mjs';
import { passwordWindowWorkload } from '../password-window-workload.mjs';

test('Checked native KDF windows verify the actual current PHC and bound result retention', async () => {
  const service = nativePassword(),
    plain = randomBytes(24).toString('base64url'),
    current = await service.hash(plain);
  const active = passwordWindowWorkload(
      service,
      { plain, currentPhc: current.phc },
      { maxCalls: 3 },
    ),
    check = active.validate('verifyCurrentPassword');
  assert.throws(() => active.validate('unknown'));
  const first = await active.workload.verifyCurrentPassword();
  for (const value of [
    undefined,
    {},
    { valid: false, rehashRecommended: false },
    { valid: true, rehashRecommended: true },
    { valid: true },
  ])
    assert.throws(() => check(value));
  check(first);
  check(await active.workload.verifyCurrentPassword());
  check(await active.workload.verifyCurrentPassword());
  await assert.rejects(active.workload.verifyCurrentPassword());
  const result = active.complete([
    { operation: 'verifyCurrentPassword', helperCalls: 2, warmupHelperCalls: 1 },
  ]);
  assert.equal(result.actualCompletedVerifications, 3);
  assert.equal(result.checkedVerifications, 3);
  assert.equal(result.allPositiveAndCurrent, true);
  assert.equal(result.activeCallbacks, 0);
  assert.equal(result.retainedVerificationResultsAfterCompletion, 0);
  await assert.rejects(active.workload.verifyCurrentPassword());
  assert.throws(() => active.complete([]));
});

test('Unchecked KDF outcomes and failed verification providers cannot qualify a window', async () => {
  const plain = randomBytes(24).toString('base64url'),
    current = await nativePassword().hash(plain),
    fixture = { plain, currentPhc: current.phc };
  const service = { verify: async () => ({ valid: true, rehashRecommended: false }) };
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => passwordWindowWorkload(service, fixture, { maxCalls }));
  const unchecked = passwordWindowWorkload(service, fixture);
  unchecked.validate('verifyCurrentPassword');
  await unchecked.workload.verifyCurrentPassword();
  await unchecked.workload.verifyCurrentPassword();
  assert.throws(() =>
    unchecked.complete([
      { operation: 'verifyCurrentPassword', helperCalls: 1, warmupHelperCalls: 1 },
    ]),
  );
  const failed = passwordWindowWorkload(
    {
      verify: async () => {
        throw new Error('Owned verification provider failed');
      },
    },
    fixture,
  );
  failed.validate('verifyCurrentPassword');
  await assert.rejects(failed.workload.verifyCurrentPassword());
  await assert.rejects(failed.workload.verifyCurrentPassword());
  assert.throws(() =>
    failed.complete([{ operation: 'verifyCurrentPassword', helperCalls: 1, warmupHelperCalls: 1 }]),
  );
});

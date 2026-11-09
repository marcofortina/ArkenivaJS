// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { realtimeWindowWorkload } from '../realtime-window-workload.mjs';
import { startRealtimeFixture } from '../realtime-fixture.mjs';

const receipt = () => ({
  actualHttpStatus: 200,
  actualEvents: 3,
  actualUtf8Bytes: 128,
  tenantScopedFramesVerified: true,
  physicalSocketClosed: true,
});
const records = [
  {
    operation: 'finiteSseResponse',
    helperCalls: 2,
    warmupHelperCalls: 1,
    sampleCount: 2,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];

test('Checked SSE capacities reject malformed values before issuer creation or exchange', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => realtimeWindowWorkload(receipt, 128, { maxCalls }));
  for (const bytes of [0, 4097, 1.5]) assert.throws(() => realtimeWindowWorkload(receipt, bytes));
  for (const streamsPerProfile of [0, 4801, 1.5])
    await assert.rejects(startRealtimeFixture(true, { checkedWindow: true, streamsPerProfile }));
  await assert.rejects(startRealtimeFixture(false, { checkedWindow: true, streamsPerProfile: 3 }));
});

test('Checked SSE windows require validation of every complete response without retaining receipts', async () => {
  let calls = 0;
  const active = realtimeWindowWorkload(
    async () => {
      calls++;
      return receipt();
    },
    128,
    { maxCalls: 3 },
  );
  await assert.rejects(active.workload.finiteSseResponse());
  assert.equal(calls, 0);
  assert.throws(() => active.validate('unknown'));
  const check = active.validate('finiteSseResponse');
  for (let index = 0; index < 3; index++) {
    const value = await active.workload.finiteSseResponse();
    assert.throws(() => check({ ...value, physicalSocketClosed: false }));
    check(value);
  }
  await assert.rejects(active.workload.finiteSseResponse());
  assert.equal(calls, 3);
  const completion = active.complete({ measure: true, records });
  assert.equal(completion.checkedStreams, 3);
  assert.equal(completion.actualEvents, 9);
  assert.equal(completion.actualUtf8Bytes, 384);
  assert.equal(completion.retainedReceipts, 0);
  assert.equal(completion.retainedEventBodies, 0);
  assert.equal(completion.activeCallbacks, 0);
  assert.equal(completion.numericObservationLimit, 3);
  assert.throws(() => active.complete({ measure: true, records }));
  await assert.rejects(active.workload.finiteSseResponse());
});

test('Checked SSE offers refuse invalid responses and missing outer validation', async () => {
  for (const invalid of [
    { actualHttpStatus: 401 },
    { actualEvents: 2 },
    { actualUtf8Bytes: 127 },
    { tenantScopedFramesVerified: false },
    { physicalSocketClosed: false },
  ]) {
    const active = realtimeWindowWorkload(async () => ({ ...receipt(), ...invalid }), 128);
    active.validate('finiteSseResponse');
    await assert.rejects(active.workload.finiteSseResponse());
    assert.throws(() => active.complete({ measure: true, records }));
  }
  const active = realtimeWindowWorkload(async () => receipt(), 128);
  active.validate('finiteSseResponse');
  for (let index = 0; index < 3; index++) await active.workload.finiteSseResponse();
  assert.throws(() => active.complete({ measure: true, records }));
});

test('Checked SSE admission waits for the actual exchange and refuses concurrent offers', async () => {
  let release,
    entered,
    calls = 0;
  const held = new Promise((done) => {
      release = done;
    }),
    began = new Promise((done) => {
      entered = done;
    }),
    active = realtimeWindowWorkload(async () => {
      calls++;
      entered();
      await held;
      return receipt();
    }, 128);
  active.validate('finiteSseResponse');
  const pending = active.workload.finiteSseResponse();
  try {
    await began;
    await assert.rejects(active.workload.finiteSseResponse());
    assert.equal(calls, 1);
    assert.throws(() => active.complete({ measure: true, records }));
  } finally {
    release();
    await pending;
  }
  await assert.rejects(active.workload.finiteSseResponse());
});

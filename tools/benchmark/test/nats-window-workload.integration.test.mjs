// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { nativeNats, verifyNats, closeNatsWorkload } from '../nats-workload.mjs';
import { natsWindowWorkload } from '../nats-window-workload.mjs';

const operation = 'publish-flush-and-dual-observed-receipt';
// Admission/cleanup control schema only; these literal timings are not performance evidence.
const records = [
  {
    operation,
    helperCalls: 2,
    warmupHelperCalls: 1,
    sampleCount: 2,
    rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
  },
];
async function ownedService() {
  assert.equal(process.env.ARKENIVA_NATS_DISPOSABLE, '1');
  const fixture = {
    url: process.env.ARKENIVA_NATS_URL,
    topic: 'comparison.' + randomBytes(16).toString('hex'),
    marker: 'owned-nats-window-payload',
    correlation: 'owned-nats-window-correlation',
    checkedWindow: true,
  };
  const service = await nativeNats(fixture);
  try {
    await verifyNats(service, fixture);
    return { service, fixture };
  } catch (error) {
    await closeNatsWorkload(service);
    await service.close();
    throw error;
  }
}

test(
  'Actual NATS window admission bounds publications and retires both receipt subscriptions',
  { timeout: 15000 },
  async () => {
    const { service, fixture } = await ownedService();
    try {
      const window = natsWindowWorkload(service, fixture, { maxCalls: 3 }),
        check = window.validate(operation);
      assert.throws(() => window.validate('foreign'));
      for (let i = 0; i < 3; i++) check(await window.workload[operation]());
      await assert.rejects(window.workload[operation]());
      const result = await window.complete(records);
      for (const key of [
        'checkedPublications',
        'completedPublications',
        'nativeObservedDeliveries',
        'serviceHandlerDeliveries',
        'unacknowledgedReceipts',
      ])
        assert.equal(result[key], 3);
      for (const key of [
        'activeCallbacks',
        'pendingReceipts',
        'ownedSubscriptions',
        'independentConnections',
        'retainedPrivateResultsAfterCompletion',
      ])
        assert.equal(result[key], 0);
      assert.equal(result.acknowledged, false);
      await assert.rejects(window.workload[operation]());
    } finally {
      await closeNatsWorkload(service);
      await service.close();
    }
  },
);

test(
  'Actual NATS windows reject unvalidated receipts and invented broker acknowledgments',
  { timeout: 20000 },
  async () => {
    for (const kind of ['unchecked', 'false-ack']) {
      const { service, fixture } = await ownedService();
      try {
        const window = natsWindowWorkload(service, fixture);
        window.validate(operation);
        if (kind === 'false-ack') {
          const publish = service.publish.bind(service);
          service.publish = async (...args) => ({
            ...(await publish(...args)),
            acknowledged: true,
          });
          await assert.rejects(window.workload[operation]());
        } else for (let i = 0; i < 3; i++) await window.workload[operation]();
        await assert.rejects(window.complete(records));
        await assert.rejects(window.workload[operation]());
      } finally {
        await closeNatsWorkload(service);
        await service.close();
      }
    }
  },
);

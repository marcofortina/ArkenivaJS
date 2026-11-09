// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mtlsWindowWorkload } from '../mtls-window-workload.mjs';
import { startMtlsFixture } from '../mtls-fixture.mjs';
import { nativeMtls, verifyMtls } from '../mtls-workload.mjs';

const receipt = () => ({
  actualMutualTlsHandshake: true,
  negotiatedHttp2: true,
  asynchronousPeerCrlVerifiedBeforeRequest: true,
  actualAuthorizedResponse: true,
});
const records = [
  {
    operation: 'freshHandshake',
    helperCalls: 2,
    warmupHelperCalls: 1,
    sampleCount: 2,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];

test('Checked mTLS capacities reject malformed values before PKI creation or exchange', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => mtlsWindowWorkload(receipt, { maxCalls }));
  for (const exchangesPerProfile of [0, 4802, 1.5])
    await assert.rejects(startMtlsFixture(true, { checkedWindow: true, exchangesPerProfile }));
  await assert.rejects(startMtlsFixture(false, { checkedWindow: true, exchangesPerProfile: 4 }));
});

test('Checked mTLS windows require validation of every complete response without retaining receipts', async () => {
  let calls = 0;
  const active = mtlsWindowWorkload(
    async () => {
      calls++;
      return receipt();
    },
    { maxCalls: 3 },
  );
  await assert.rejects(active.workload.freshHandshake());
  assert.equal(calls, 0);
  assert.throws(() => active.validate('unknown'));
  const check = active.validate('freshHandshake');
  for (let index = 0; index < 3; index++) {
    const value = await active.workload.freshHandshake();
    assert.throws(() => check({ ...value, actualAuthorizedResponse: false }));
    check(value);
  }
  await assert.rejects(active.workload.freshHandshake());
  assert.equal(calls, 3);
  const completion = active.complete({ measure: true, records });
  assert.equal(completion.checkedExchanges, 3);
  assert.equal(completion.retainedResults, 0);
  assert.equal(completion.freshNonResumedTls13, true);
  assert.equal(completion.physicalSessionsClosed, true);
  assert.equal(completion.activeCallbacks, 0);
  assert.equal(completion.numericObservationLimit, 3);
  assert.throws(() => active.complete({ measure: true, records }));
  await assert.rejects(active.workload.freshHandshake());
});

test(
  'Actual checked TLS windows reconcile fresh sessions and both independent CRL checks',
  { timeout: 30000 },
  async () => {
    const authority = await startMtlsFixture(true, { checkedWindow: true, exchangesPerProfile: 4 }),
      service = nativeMtls(authority.fixture);
    try {
      for (let profile = 0; profile < 4; profile++) {
        await verifyMtls(service, authority.fixture);
        const active = mtlsWindowWorkload(() => verifyMtls(service, authority.fixture), {
            maxCalls: 3,
          }),
          check = active.validate('freshHandshake');
        for (let index = 0; index < 3; index++) check(await active.workload.freshHandshake());
        const observed = active.complete({ measure: true, records });
        assert.equal(observed.checkedExchanges, 3);
        assert.equal(observed.physicalSessionsClosed, true);
        assert.equal(observed.retainedResults, 0);
      }
      await authority.quiescent();
      const observed = authority.verify(16);
      for (const field of [
        'actualAuthorizedHttp2Requests',
        'actualClientPeerCrlChecks',
        'actualServerPeerCrlChecks',
        'independentlyObservedFreshTls13Sessions',
      ])
        assert.equal(observed[field], 16);
      for (const field of [
        'resumedTlsSessions',
        'activeSessions',
        'pendingProviderWork',
        'rejectedSessions',
        'failedApplicationRequests',
      ])
        assert.equal(observed[field], 0);
      await authority.close();
    } finally {
      await authority.close();
    }
  },
);

test(
  'The checked TLS authority rejects excess sessions without concealing the failed attempt',
  { timeout: 30000 },
  async () => {
    const authority = await startMtlsFixture(true, { checkedWindow: true, exchangesPerProfile: 1 }),
      service = nativeMtls(authority.fixture);
    try {
      for (let index = 0; index < 4; index++) await verifyMtls(service, authority.fixture);
      await authority.quiescent();
      assert.equal(authority.verify(4).independentlyObservedFreshTls13Sessions, 4);
      await assert.rejects(verifyMtls(service, authority.fixture));
      await authority.quiescent();
      assert.throws(() => authority.verify(4));
    } finally {
      await authority.close();
    }
  },
);

test('Checked mTLS offers refuse invalid responses and missing outer validation', async () => {
  for (const invalid of [
    { actualMutualTlsHandshake: false },
    { negotiatedHttp2: false },
    { asynchronousPeerCrlVerifiedBeforeRequest: false },
    { actualAuthorizedResponse: false },
  ]) {
    const active = mtlsWindowWorkload(async () => ({ ...receipt(), ...invalid }));
    active.validate('freshHandshake');
    await assert.rejects(active.workload.freshHandshake());
    assert.throws(() => active.complete({ measure: true, records }));
  }
  const active = mtlsWindowWorkload(async () => receipt());
  active.validate('freshHandshake');
  for (let index = 0; index < 3; index++) await active.workload.freshHandshake();
  assert.throws(() => active.complete({ measure: true, records }));
});

test('Checked mTLS admission waits for the actual exchange and refuses concurrent offers', async () => {
  let release,
    entered,
    calls = 0;
  const held = new Promise((done) => {
      release = done;
    }),
    began = new Promise((done) => {
      entered = done;
    }),
    active = mtlsWindowWorkload(async () => {
      calls++;
      entered();
      await held;
      return receipt();
    });
  active.validate('freshHandshake');
  const pending = active.workload.freshHandshake();
  try {
    await began;
    await assert.rejects(active.workload.freshHandshake());
    assert.equal(calls, 1);
    assert.throws(() => active.complete({ measure: true, records }));
  } finally {
    release();
    await pending;
  }
  await assert.rejects(active.workload.freshHandshake());
});

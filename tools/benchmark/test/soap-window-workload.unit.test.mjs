// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { startSoapFixture } from '../soap-fixture.mjs';
import { soapWindowWorkload } from '../soap-window-workload.mjs';
import {
  nativeSoap,
  verifySoap,
  closeSoapObservations,
  soapReceiptDigest,
  verifySoapResult,
} from '../soap-workload.mjs';

test('Declared SOAP receipt limits remain finite and preserve the legacy default bound', async () => {
  for (const maxReceipts of [0, 19209, 1.5])
    assert.throws(() => soapReceiptDigest([], { maxReceipts }));
  assert.throws(() => soapReceiptDigest(Array(513).fill({})));
  for (const receiptsPerProfile of [0, 1, 4803, 2.5])
    await assert.rejects(startSoapFixture({ checkedWindow: true, receiptsPerProfile }));
});

test(
  'Checked SOAP windows reconcile actual native HTTPS scalars, receipts and odd input distributions',
  { timeout: 30000 },
  async () => {
    const authority = await startSoapFixture({ checkedWindow: true, receiptsPerProfile: 5 }),
      service = await nativeSoap(authority.fixture),
      operation = 'read-stock-verified-https',
      profiles = [];
    try {
      for (let profile = 0; profile < 4; profile++) {
        await verifySoap(service, authority.fixture);
        for (const maxCalls of [0, 4801, 1.5])
          assert.throws(() => soapWindowWorkload(service, authority.fixture, { maxCalls }));
        const active = soapWindowWorkload(service, authority.fixture, { maxCalls: 3 }),
          check = active.validate(operation),
          elapsed = [];
        assert.throws(() => active.validate('unknown'));
        for (let i = 0; i < 3; i++) {
          const began = process.hrtime.bigint(),
            result = await active.workload[operation]();
          elapsed.push(Number(process.hrtime.bigint() - began) / 1e6);
          assert.throws(() => check(false));
          check(result);
        }
        await assert.rejects(active.workload[operation]());
        const result = await active.complete([
          {
            operation,
            sampleCount: 2,
            helperCalls: 2,
            warmupHelperCalls: 1,
            rawLatency: { unit: 'batch-milliseconds', values: elapsed.slice(1) },
          },
        ]);
        assert.equal(result.actualCallCallbacks, 3);
        assert.equal(result.checkedDecodedResults, 3);
        assert.equal(result.successfulDecodedCalls, 3);
        assert.equal(result.verificationCalls, 2);
        assert.equal(result.totalCalls, 5);
        assert.deepEqual(result.inputCounts, [3, 2]);
        assert.equal(result.distinctLocalCorrelations, 5);
        assert.equal(result.distinctServerReceipts, 5);
        for (const key of [
          'activeCallbacks',
          'retainedReceipts',
          'ownedWorkloadLeases',
          'retainedLocalCorrelations',
          'retainedServerReceipts',
        ])
          assert.equal(result[key], 0);
        assert.equal(result.receiptCapacity, 5);
        assert.match(result.receiptDigest, /^[a-f0-9]{64}$/);
        profiles.push(result);
        await assert.rejects(active.complete([]));
        await assert.rejects(active.workload[operation]());
        await closeSoapObservations(service);
      }
      await authority.quiescent();
      const protocol = authority.verify(20, profiles, true);
      assert.equal(protocol.actualNativeRequests, 20);
      assert.equal(protocol.decodedResponseCount, 20);
      assert.equal(protocol.independentReceiptIntegrity, true);
      assert.equal(protocol.failedRequests, 0);
      assert.ok(protocol.observedRequestXmlBytes > 0);
      assert.ok(protocol.observedResponseXmlBytes > 0);
    } finally {
      try {
        await closeSoapObservations(service);
        await service.close();
      } finally {
        await authority.close();
      }
    }
  },
);

test(
  'Unvalidated actual HTTPS results cannot complete a checked SOAP window',
  { timeout: 15000 },
  async () => {
    const authority = await startSoapFixture(),
      fixture = { ...authority.fixture, checkedWindow: true, receiptsPerProfile: 5 },
      service = await nativeSoap(fixture),
      operation = 'read-stock-verified-https';
    try {
      await verifySoap(service, fixture);
      const active = soapWindowWorkload(service, fixture);
      active.validate(operation);
      await active.workload[operation]();
      await active.workload[operation]();
      await assert.rejects(active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
    } finally {
      try {
        await closeSoapObservations(service);
        await service.close();
        await authority.quiescent();
        assert.equal(authority.verify(4).actualNativeRequests, 4);
      } finally {
        await authority.close();
      }
    }
  },
);

test(
  'Owned HTTPS fixture refuses excess calls after a verified complete receipt budget',
  { timeout: 15000 },
  async () => {
    const authority = await startSoapFixture({ checkedWindow: true, receiptsPerProfile: 2 }),
      service = await nativeSoap(authority.fixture),
      client = await service.createClient('comparison.v1'),
      profiles = [];
    try {
      for (let profile = 0; profile < 4; profile++) {
        const rows = [];
        for (let index = 0; index < 2; index++) {
          const result = await client.call('ReadStock', {
            sku: authority.fixture.marker + '-' + index,
          });
          rows.push({ receipt: verifySoapResult(result), index, quantity: result.data.quantity });
        }
        profiles.push({
          totalCalls: 2,
          inputCounts: [1, 1],
          receiptDigest: soapReceiptDigest(rows),
        });
      }
      await authority.quiescent();
      assert.equal(authority.verify(8, profiles, true).actualNativeRequests, 8);
      await assert.rejects(client.call('ReadStock', { sku: authority.fixture.marker + '-0' }));
      assert.throws(() => authority.verify(8, profiles, true));
    } finally {
      try {
        await client.close();
        await service.close();
      } finally {
        await authority.close();
      }
    }
  },
);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { startGrpcFixture } from '../grpc-fixture.mjs';
import { grpcWindowWorkload } from '../grpc-window-workload.mjs';
import {
  nativeGrpc,
  verifyGrpc,
  closeGrpcObservations,
  grpcReceiptDigest,
} from '../grpc-workload.mjs';

test('Checked gRPC receipt capacities preserve the finite legacy bound', async () => {
  for (const maxReceipts of [0, 19205, 1.5])
    assert.throws(() => grpcReceiptDigest([], { maxReceipts }));
  assert.throws(() => grpcReceiptDigest(Array(513).fill({})));
  for (const receiptsPerProfile of [0, 4802, 1.5])
    await assert.rejects(startGrpcFixture({ checkedWindow: true, receiptsPerProfile }));
});

test(
  'Actual mutual-TLS unary windows check every result and retire private receipts',
  { timeout: 30000 },
  async () => {
    const authority = await startGrpcFixture(),
      fixture = { ...authority.fixture, checkedWindow: true, receiptsPerProfile: 4 },
      service = nativeGrpc(fixture),
      operation = 'mutual-tls-unary-bounce';
    try {
      await verifyGrpc(service, fixture);
      for (const maxCalls of [0, 4801, 1.5])
        assert.throws(() => grpcWindowWorkload(service, fixture, { maxCalls }));
      const active = grpcWindowWorkload(service, fixture, { maxCalls: 3 }),
        check = active.validate(operation),
        elapsed = [];
      assert.throws(() => active.validate('unknown'));
      for (let index = 0; index < 3; index++) {
        const began = process.hrtime.bigint(),
          result = await active.workload[operation]();
        elapsed.push(Number(process.hrtime.bigint() - began) / 1e6);
        assert.throws(() => check(false));
        check(result);
      }
      await assert.rejects(active.workload[operation]());
      const completion = await active.complete([
        {
          operation,
          helperCalls: 2,
          warmupHelperCalls: 1,
          sampleCount: 2,
          rawLatency: { unit: 'batch-milliseconds', values: elapsed.slice(1) },
        },
      ]);
      for (const field of ['actualUnaryCallbacks', 'successfulUnaryEchoes', 'checkedUnaryResults'])
        assert.equal(completion[field], 3);
      assert.equal(completion.totalUnaryCalls, 4);
      assert.equal(completion.receiptCapacity, 4);
      assert.equal(completion.verificationStreams, 1);
      assert.equal(completion.verificationStreamMessages, 3);
      assert.equal(completion.serviceClosed, true);
      for (const field of [
        'activeCallbacks',
        'retainedReceipts',
        'retainedPrivateResultsAfterCompletion',
      ])
        assert.equal(completion[field], 0);
      assert.ok(completion.requestMessageBytes > 0);
      assert.equal(completion.requestMessageBytes, completion.responseMessageBytes);
      assert.equal(completion.messageByteScope, 'serialized-protobuf-only');
      assert.equal(completion.http2TlsFramingBytes, null);
      assert.match(completion.receiptDigest, /^[a-f0-9]{64}$/);
      assert.equal(authority.verify(1, [completion], true).actualUnaryCalls, 4);
      const privateValues = [...authority.privacyValues];
      assert.ok(privateValues.includes(fixture.marker));
      await authority.close();
      assert.deepEqual(authority.privacyValues, privateValues);
      assert.ok(privateValues.every((value) => !JSON.stringify(completion).includes(value)));
      await assert.rejects(active.complete([]));
      await assert.rejects(active.workload[operation]());
    } finally {
      closeGrpcObservations(service);
      try {
        await service.close();
      } finally {
        await authority.close();
      }
    }
  },
);

test(
  'Unvalidated mutual-TLS echoes cannot complete a checked gRPC window',
  { timeout: 30000 },
  async () => {
    const authority = await startGrpcFixture(),
      fixture = { ...authority.fixture, checkedWindow: true, receiptsPerProfile: 3 },
      service = nativeGrpc(fixture),
      operation = 'mutual-tls-unary-bounce';
    try {
      await verifyGrpc(service, fixture);
      const active = grpcWindowWorkload(service, fixture);
      active.validate(operation);
      await active.workload[operation]();
      await active.workload[operation]();
      await assert.rejects(active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
    } finally {
      closeGrpcObservations(service);
      try {
        await service.close();
      } finally {
        await authority.close();
      }
    }
  },
);

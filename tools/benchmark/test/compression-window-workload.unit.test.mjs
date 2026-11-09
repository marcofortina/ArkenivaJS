// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataCompressionPlugin, COMPRESSION_CAPABILITY } from '@arkenivajs/data-compression';
import { nativeCompression, compressionSettings, payload } from '../compression-workload.mjs';
import {
  compressionWindowOperations,
  compressionWindowWorkload,
} from '../compression-window-workload.mjs';

test('Checked native and public compression windows consume and verify complete streams', async () => {
  const app = await createApplication({
    service: { name: 'compression-window-test', version: '1.0.0', environment: 'test' },
    plugins: [dataCompressionPlugin(compressionSettings)],
  });
  try {
    await app.start();
    for (const service of [nativeCompression(), app.resolve(COMPRESSION_CAPABILITY)])
      for (const operation of compressionWindowOperations) {
        const active = compressionWindowWorkload(service, { maxCalls: 3 }),
          check = active.validate(operation);
        assert.throws(() => active.validate('unknown'));
        const first = await active.workload[operation]();
        for (const changed of [
          { sourceRetired: false },
          { inputBytes: -1 },
          { uncompressedBytes: payload.length - 1 },
          { outputDigest: 'wrong' },
          { firstInputMs: null },
          { streamElapsedMs: NaN },
          { validationMs: -1 },
          { compressionRatio: 0 },
          { sourcePulls: -1 },
          { consumerPulls: 0 },
        ])
          assert.throws(() => check({ ...first, ...changed }));
        check(first);
        check(await active.workload[operation]());
        check(await active.workload[operation]());
        await assert.rejects(active.workload[operation]());
        const result = active.complete([{ operation, helperCalls: 2, warmupHelperCalls: 1 }]);
        assert.equal(result.actualCompletedStreams, 3);
        assert.equal(result.observedTotals.uncompressedBytes, 3 * payload.length);
        assert.equal(result.inputUnchanged, true);
        assert.equal(result.everySourceRetired, true);
        assert.equal(result.retainedStreamPayloadsAfterCompletion, 0);
        for (const key of [
          'firstInputMs',
          'firstOutputByteMs',
          'streamElapsedMs',
          'validationMs',
        ]) {
          assert.equal(result[key].warmup.length, 1);
          assert.equal(result[key].steady.length, 2);
        }
        await assert.rejects(active.workload[operation]());
        assert.throws(() => active.complete([]));
      }
  } finally {
    await app.stop();
  }
});

test('Compression windows refuse unchecked streams and invalid finite capacities', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => compressionWindowWorkload(nativeCompression(), { maxCalls }));
  const active = compressionWindowWorkload(nativeCompression()),
    operation = compressionWindowOperations[0];
  active.validate(operation);
  await active.workload[operation]();
  await active.workload[operation]();
  assert.throws(() => active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
});

test('Actual corrupt and truncated codec outputs cannot qualify a completed window', async () => {
  for (const [operation, method, bytes] of [
    [compressionWindowOperations[0], 'gzip', Buffer.from('invalid gzip stream')],
    [compressionWindowOperations[1], 'gunzip', payload.subarray(0, 3)],
  ]) {
    const active = compressionWindowWorkload({
      async *[method](input) {
        for await (const chunk of input) assert.ok(chunk.length > 0);
        yield bytes;
      },
    });
    active.validate(operation);
    await assert.rejects(active.workload[operation]());
    assert.throws(() => active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
  }
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataCompressionPlugin, COMPRESSION_CAPABILITY } from '@arkenivajs/data-compression';
import { compressionSettings, producerPlateau } from '../compression-workload.mjs';
import { compressionZipFixture, compressionZipOperation } from '../compression-zip-workload.mjs';
import { compressionZipPressureProbes } from '../compression-zip-pressure.mjs';

test('An early ZIP pressure limit failure closes the owned input and leaves the public lane usable', async () => {
  const app = await createApplication({
    service: { name: 'zip-pressure-limit-unit', version: '1.0.0', environment: 'test' },
    plugins: [dataCompressionPlugin(compressionSettings)],
  });
  await app.start();
  let input;
  try {
    const service = app.resolve(COMPRESSION_CAPABILITY),
      fixture = compressionZipFixture();
    const restricted = {
      createZip(entries) {
        input = entries[0].data;
        return service.createZip(entries, { maxUncompressedBytes: 4096, maxEntryBytes: 4096 });
      },
      iterateZip: service.iterateZip,
    };
    await assert.rejects(compressionZipPressureProbes(restricted, fixture), {
      code: 'EK_ARCHIVE_LIMIT',
    });
    assert.equal(input.destroyed, true);
    assert.equal(input.closed, true);
    for (const operation of ['createZip', 'iterateZip'])
      assert.equal(
        (await compressionZipOperation(service, operation, fixture)).contentsVerified,
        true,
      );
  } finally {
    await app.stop();
  }
});

// A timer callback alone is insufficient evidence that the full hold elapsed.
test('A stable compression producer remains held for at least 50 monotonic milliseconds', async () => {
  const producer = { pulls: 2, retired: false };
  const observed = await producerPlateau(producer, 10);
  assert.ok(observed.observedConsumerHoldMs >= 50);
  assert.equal(observed.producerPullsAtPlateau, 2);
  assert.equal(observed.producerPullsAfterHold, 2);
  assert.equal(observed.producerFinishedDuringHold, false);
});

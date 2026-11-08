// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { zipSync } from 'fflate';
import { createApplication } from '@arkenivajs/core';
import { dataCompressionPlugin, COMPRESSION_CAPABILITY } from '@arkenivajs/data-compression';
import { nativeStreamingZip } from '../compression-zip-native.mjs';
import { collect, entries, compressionSettings } from '../compression-workload.mjs';
import {
  compressionZipFixture,
  compressionZipFixtureFromWire,
  compressionZipOperation,
  verifyCompressionZip,
  compressionZipWorkload,
  compressionZipObservations,
  compressionZipPrivateValues,
} from '../compression-zip-workload.mjs';

test('The approved ZIP input has stable timestamps and exact bytes shared by every profile', () => {
  const a = compressionZipFixture(),
    b = compressionZipFixture();
  assert.deepEqual(a, b);
  assert.equal(a.archiveSha256, createHash('sha256').update(a.archive).digest('hex'));
  assert.ok(a.archive.length > 0 && a.archive.length <= 65536);
});

test('The ZIP archive survives real JSON serialization and rejects noncanonical or oversized IPC data', () => {
  const fixture = compressionZipFixture(),
    wire = {
      archiveBase64: Buffer.from(fixture.archive).toString('base64'),
      archiveSha256: fixture.archiveSha256,
    },
    decoded = compressionZipFixtureFromWire(JSON.parse(JSON.stringify(wire)));
  assert.deepEqual(Buffer.from(decoded.archive), Buffer.from(fixture.archive));
  for (const archiveBase64 of ['', '?', 'AA=', 'AB==', 'A'.repeat(87388), null])
    assert.throws(() => compressionZipFixtureFromWire({ ...wire, archiveBase64 }));
  assert.throws(() => compressionZipFixtureFromWire({ ...wire, archiveSha256: '0'.repeat(64) }));
  assert.throws(() => compressionZipFixtureFromWire({ ...wire, extra: true }));
});

test('Native and public ZIP operations report complete streams, byte identity and actual first boundaries', async () => {
  const app = await createApplication({
    service: { name: 'zip-observation-unit', version: '1.0.0', environment: 'test' },
    plugins: [dataCompressionPlugin(compressionSettings)],
  });
  await app.start();
  try {
    const fixture = compressionZipFixture(),
      original = Buffer.from(fixture.archive);
    for (const service of [nativeStreamingZip(), app.resolve(COMPRESSION_CAPABILITY)])
      for (const operation of ['createZip', 'iterateZip']) {
        const result = await compressionZipOperation(service, operation, fixture);
        assert.equal(result.operation, operation);
        assert.equal(result.entries, 2);
        assert.equal(result.inputRetired, true);
        assert.equal(result.contentsVerified, true);
        assert.equal(result.contentDigests.length, 2);
        assert.equal(
          result.uncompressedBytes,
          entries().reduce((sum, entry) => sum + entry.data.length, 0),
        );
        assert.ok(result.compressedBytes > 0 && result.compressedBytes < result.uncompressedBytes);
        assert.ok(Number.isFinite(result.firstInputByteMs) && result.firstInputByteMs >= 0);
        assert.ok(Number.isFinite(result.firstOutputByteMs) && result.firstOutputByteMs >= 0);
        assert.ok(result.streamElapsedMs > 0 && result.validationMs >= 0);
        assert.equal(
          result.outputBytesPerSecond,
          (result.outputBytes * 1000) / result.streamElapsedMs,
        );
        if (operation === 'iterateZip') assert.ok(result.firstArchiveEntryMs >= 0);
        else assert.equal(result.entryDataSourcesRetired, 2);
        for (const value of compressionZipPrivateValues)
          assert.equal(JSON.stringify(result).includes(value), false);
      }
    assert.deepEqual(Buffer.from(fixture.archive), original);
  } finally {
    await app.stop();
  }
});

test('Actual ZIP callbacks must reconcile every warmup and measured observation before phase assignment', async () => {
  const service = nativeStreamingZip(),
    fixture = compressionZipFixture();
  assert.throws(() => compressionZipWorkload(service));
  await verifyCompressionZip(service, fixture);
  assert.deepEqual(compressionZipObservations(service, { measure: false, records: [] }), {
    completedStreams: true,
    sampledOperations: 0,
  });
  const workload = compressionZipWorkload(service);
  for (const callback of Object.values(workload)) for (let i = 0; i < 5; i++) await callback();
  const records = Object.keys(workload).map((operation) => ({
    operation,
    sampleCount: 3,
    warmupIterations: 2,
  }));
  assert.throws(() => compressionZipObservations(service, { measure: false, records: [] }));
  assert.throws(() =>
    compressionZipObservations(service, {
      measure: true,
      records: records.map((r) => ({ ...r, sampleCount: 4 })),
    }),
  );
  const result = compressionZipObservations(service, { measure: true, records });
  assert.equal(result.sampledOperations, 6);
  for (const calls of Object.values(result.streams))
    assert.deepEqual(
      calls.map((call) => call.phase),
      ['warmup', 'warmup', 'measured', 'measured', 'measured'],
    );
  assert.ok(result.nativeHarnessQueue.maximumCallbackQueueBytes > 0);
  assert.equal(result.opaqueCodecBufferBytes, null);
});

test('The ZIP observation limit rejects the next callback instead of silently truncating data', async () => {
  const service = nativeStreamingZip();
  await verifyCompressionZip(service, compressionZipFixture());
  const work = compressionZipWorkload(service)['createZip-validated-zip-stream'];
  for (let i = 0; i < 128; i++) await work();
  await assert.rejects(work(), /observation bound was exceeded/);
});

test('ZIP verification rejects changed input before calling a service and rejects unconsumed sources', async () => {
  const fixture = compressionZipFixture();
  fixture.archive[0] ^= 1;
  let called = false;
  await assert.rejects(
    compressionZipOperation(
      {
        createZip() {
          called = true;
        },
      },
      'createZip',
      fixture,
    ),
  );
  assert.equal(called, false);
  const valid = compressionZipFixture();
  await assert.rejects(
    compressionZipOperation(
      {
        async *createZip() {
          yield valid.archive;
        },
      },
      'createZip',
      valid,
    ),
  );
});

test('Independent ZIP decoding rejects wrong entry metadata after the source was fully consumed', async () => {
  const fixture = compressionZipFixture();
  await assert.rejects(
    compressionZipOperation(
      {
        async *createZip(input) {
          for await (const entry of input) await collect(entry.data);
          yield zipSync({ [entries()[0].path]: new Uint8Array() });
        },
      },
      'createZip',
      fixture,
    ),
  );
});

test('ZIP extraction rejects altered content while retiring the iterator', async () => {
  let retired = false;
  const fixture = compressionZipFixture();
  await assert.rejects(
    compressionZipOperation(
      {
        async *iterateZip(input) {
          await collect(input);
          try {
            for (const entry of entries()) {
              const bytes = Buffer.from(entry.data);
              bytes[0] ^= 1;
              yield {
                path: entry.path,
                type: 'file',
                sizeBytes: bytes.length,
                data: (async function* () {
                  yield bytes;
                })(),
              };
            }
          } finally {
            retired = true;
          }
        },
      },
      'iterateZip',
      fixture,
    ),
  );
  assert.equal(retired, true);
});

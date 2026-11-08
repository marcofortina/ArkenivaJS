// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { zipSync } from 'fflate';
import { compressionFixture, entries } from './compression-workload.mjs';
import { nativeStreamingZip, nativeZipQueueObservations } from './compression-zip-native.mjs';

const digest = (value) => createHash('sha256').update(value).digest('hex');
const states = new WeakMap();
const operations = ['createZip', 'iterateZip'];

/** Prepare one parent-owned archive for all four profiles, independent of wall-clock timestamps. */
export function compressionZipFixture() {
  const archive = zipSync(Object.fromEntries(entries().map((entry) => [entry.path, entry.data])), {
    level: 6,
    mtime: new Date('2026-01-01T00:00:00.000Z'),
  });
  assert.ok(archive.length > 0 && archive.length <= 65536);
  return { archive, archiveSha256: digest(archive) };
}

/** Preserve binary archive ownership through the runner's JSON IPC and supervised bridge. */
export function compressionZipFixtureFromWire(fixture) {
  assert.deepEqual(Object.keys(fixture).sort(), ['archiveBase64', 'archiveSha256']);
  const { archiveBase64, archiveSha256 } = fixture;
  assert.ok(
    typeof archiveBase64 === 'string' &&
      archiveBase64.length > 0 &&
      archiveBase64.length <= 87384 &&
      archiveBase64.length % 4 === 0 &&
      /^[A-Za-z0-9+/]+={0,2}$/.test(archiveBase64),
  );
  assert.match(archiveSha256, /^[a-f0-9]{64}$/);
  const archive = Buffer.from(archiveBase64, 'base64');
  assert.ok(archive.length > 0 && archive.length <= 65536);
  assert.equal(archive.toString('base64'), archiveBase64, 'ZIP IPC requires canonical base64');
  assert.equal(digest(archive), archiveSha256);
  return { archive, archiveSha256 };
}

/** Observe complete finite ZIP streams; contents and filenames stay outside observations. */
export async function compressionZipOperation(service, operation, fixture) {
  assert.ok(operations.includes(operation));
  assert.ok(fixture.archive instanceof Uint8Array && fixture.archive.length <= 65536);
  assert.equal(digest(fixture.archive), fixture.archiveSha256);
  const expected = entries(),
    began = performance.now(),
    encoded = [],
    outputDigests = [],
    expectedDigests = expected.map((entry) => digest(entry.data)),
    value = {
      operation,
      firstInputByteMs: null,
      firstArchiveEntryMs: null,
      firstOutputByteMs: null,
      streamElapsedMs: null,
      validationMs: null,
      inputBytes: 0,
      outputBytes: 0,
      sourcePulls: 0,
      consumerPulls: 0,
      observedMaxInputChunkBytes: 0,
      observedMaxOutputChunkBytes: 0,
      inputRetired: false,
      entryDataSourcesRetired: 0,
      entries: 0,
    };
  const input = async function* (bytes) {
    for (let offset = 0; offset < bytes.length; offset += 128) {
      const chunk = bytes.subarray(offset, offset + 128);
      value.firstInputByteMs ??= performance.now() - began;
      value.inputBytes += chunk.length;
      value.sourcePulls++;
      value.observedMaxInputChunkBytes = Math.max(value.observedMaxInputChunkBytes, chunk.length);
      yield chunk;
    }
  };
  const observeOutput = (bytes) => {
    assert.ok(bytes instanceof Uint8Array && bytes.length <= 65536);
    value.outputBytes += bytes.length;
    assert.ok(value.outputBytes <= 65536);
    value.consumerPulls++;
    value.observedMaxOutputChunkBytes = Math.max(value.observedMaxOutputChunkBytes, bytes.length);
    if (bytes.length) value.firstOutputByteMs ??= performance.now() - began;
  };
  if (operation === 'createZip') {
    const source = (async function* () {
      try {
        for (const entry of expected)
          yield {
            path: entry.path,
            data: (async function* () {
              try {
                yield* input(entry.data);
              } finally {
                value.entryDataSourcesRetired++;
              }
            })(),
          };
      } finally {
        value.inputRetired = true;
      }
    })();
    try {
      for await (const chunk of service.createZip(source)) {
        observeOutput(chunk);
        encoded.push(Buffer.from(chunk));
      }
      assert.equal(value.inputRetired, true);
    } finally {
      await source.return();
    }
  } else {
    const source = (async function* () {
      try {
        yield* input(fixture.archive);
      } finally {
        value.inputRetired = true;
      }
    })();
    try {
      for await (const entry of service.iterateZip(source)) {
        value.firstArchiveEntryMs ??= performance.now() - began;
        assert.equal(value.inputRetired, true, 'The bounded archive input must be exhausted');
        const expectedEntry = expected[value.entries];
        assert.ok(expectedEntry, 'The ZIP comparison returned an extra entry');
        assert.equal(entry.path, expectedEntry.path);
        assert.equal(entry.type, 'file');
        const hash = createHash('sha256');
        let bytes = 0;
        for await (const chunk of entry.data) {
          observeOutput(chunk);
          bytes += chunk.length;
          hash.update(chunk);
        }
        assert.equal(bytes, expectedEntry.data.length);
        if (entry.sizeBytes !== undefined) assert.equal(entry.sizeBytes, bytes);
        outputDigests.push(hash.digest('hex'));
        value.entries++;
      }
      assert.equal(value.inputRetired, true);
    } finally {
      await source.return();
    }
  }
  value.streamElapsedMs = performance.now() - began;
  const validating = performance.now();
  if (operation === 'createZip') {
    const archive = Buffer.concat(encoded);
    for await (const entry of nativeStreamingZip().iterateZip(archive)) {
      const expectedEntry = expected[value.entries];
      assert.ok(expectedEntry, 'The encoded ZIP returned an extra entry');
      assert.equal(entry.path, expectedEntry.path);
      assert.equal(entry.sizeBytes, expectedEntry.data.length);
      const hash = createHash('sha256');
      let bytes = 0;
      for await (const chunk of entry.data) {
        bytes += chunk.length;
        assert.ok(bytes <= expectedEntry.data.length);
        hash.update(chunk);
      }
      assert.equal(bytes, expectedEntry.data.length);
      outputDigests.push(hash.digest('hex'));
      value.entries++;
    }
    assert.equal(
      value.inputBytes,
      expected.reduce((sum, entry) => sum + entry.data.length, 0),
    );
    assert.equal(value.entryDataSourcesRetired, expected.length);
  } else {
    assert.equal(value.inputBytes, fixture.archive.length);
    assert.equal(
      value.outputBytes,
      expected.reduce((sum, entry) => sum + entry.data.length, 0),
    );
  }
  assert.equal(value.inputRetired, true);
  assert.equal(value.entries, expected.length);
  assert.deepEqual(outputDigests, expectedDigests);
  assert.equal(digest(fixture.archive), fixture.archiveSha256, 'The fixed archive was mutated');
  assert.ok(
    Number.isFinite(value.firstInputByteMs) &&
      value.firstInputByteMs >= 0 &&
      Number.isFinite(value.firstOutputByteMs) &&
      value.firstOutputByteMs >= 0 &&
      value.streamElapsedMs > 0,
  );
  value.validationMs = performance.now() - validating;
  value.compressedBytes = operation === 'createZip' ? value.outputBytes : value.inputBytes;
  value.uncompressedBytes = operation === 'createZip' ? value.inputBytes : value.outputBytes;
  assert.ok(value.compressedBytes > 0 && value.uncompressedBytes > 0);
  value.compressionRatio = value.uncompressedBytes / value.compressedBytes;
  value.inputBytesPerSecond = (value.inputBytes * 1000) / value.streamElapsedMs;
  value.outputBytesPerSecond = (value.outputBytes * 1000) / value.streamElapsedMs;
  value.contentDigests = outputDigests;
  value.contentsVerified = true;
  return value;
}

/** Untimed interoperability and byte-ownership checks precede all sampling. */
export async function verifyCompressionZip(service, fixture) {
  for (const operation of operations) await compressionZipOperation(service, operation, fixture);
  states.set(service, { fixture, calls: { createZip: [], iterateZip: [] } });
  return { checkedOperations: 2, checkedEntriesPerOperation: 2, inputArchiveUnchanged: true };
}

/** Retain every actual callback under an explicit bound, including warmup. */
export function compressionZipWorkload(service) {
  const state = states.get(service);
  assert.ok(state, 'ZIP verification must precede the workload');
  return Object.fromEntries(
    operations.map((operation) => [
      operation + '-validated-zip-stream',
      async () => {
        assert.ok(state.calls[operation].length < 128, 'The ZIP observation bound was exceeded');
        state.calls[operation].push(
          await compressionZipOperation(service, operation, state.fixture),
        );
        return true;
      },
    ]),
  );
}

/** Reconcile actual callback counts before marking their chronological phases. */
export function compressionZipObservations(service, { measure, records }) {
  const state = states.get(service);
  assert.ok(state);
  if (!measure) {
    assert.equal(records.length, 0);
    assert.ok(operations.every((operation) => state.calls[operation].length === 0));
    return { completedStreams: true, sampledOperations: 0 };
  }
  assert.equal(records.length, operations.length);
  const streams = {};
  for (const operation of operations) {
    const record = records.find((entry) => entry.operation === operation + '-validated-zip-stream');
    assert.ok(record);
    const calls = state.calls[operation];
    assert.equal(calls.length, record.sampleCount + record.warmupIterations);
    assert.ok(calls.length > 0 && calls.length <= 128);
    streams[operation] = calls.map((value, index) => ({
      ...value,
      phase: index < record.warmupIterations ? 'warmup' : 'measured',
    }));
  }
  return {
    completedStreams: true,
    sampledOperations: records.reduce((sum, record) => sum + record.sampleCount, 0),
    streams,
    nativeHarnessQueue: nativeZipQueueObservations(service),
    opaqueCodecBufferBytes: null,
    largePressureProbe: null,
  };
}

export const compressionZipPrivateValues = Object.freeze(Object.values(compressionFixture));

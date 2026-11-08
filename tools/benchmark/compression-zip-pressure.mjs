// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { performance } from 'node:perf_hooks';
import { compressionFixture, pressureCorpus, producerPlateau } from './compression-workload.mjs';
import { nativeStreamingZip, nativeZipQueueObservations } from './compression-zip-native.mjs';
import { compressionZipOperation } from './compression-zip-workload.mjs';

const maximumArchiveBytes = 16 * 1024 ** 2;
const fixedTimestamp = '2026-01-01T00:00:00.000Z';

/** Observe only a harness-owned Readable queue and the producer's actual boundary progress. */
function observedSource(chunks) {
  const state = { pulls: 0, bytes: 0, retired: false, observedPeakQueueBytes: 0 };
  let stream;
  const sample = () => {
    state.observedPeakQueueBytes = Math.max(state.observedPeakQueueBytes, stream.readableLength);
  };
  stream = Readable.from(
    (async function* () {
      try {
        for await (const chunk of chunks) {
          state.pulls++;
          state.bytes += chunk.length;
          sample();
          yield chunk;
        }
      } finally {
        state.retired = true;
      }
    })(),
    { objectMode: false, highWaterMark: 16384 },
  );
  stream.on('readable', sample);
  return {
    state,
    stream,
    async retire() {
      stream.destroy();
      await finished(stream, { cleanup: true }).catch(() => undefined);
      stream.removeListener('readable', sample);
    },
  };
}

/** The shared 64 KiB fixture block is repeated lazily; the plaintext is never collected. */
async function* plainChunks(corpus) {
  for (let offset = 0; offset < corpus.bytes; offset += 4096) {
    const inside = offset % corpus.block.length;
    yield corpus.block.subarray(inside, inside + 4096);
  }
}

async function* archiveChunks(archive) {
  for (let offset = 0; offset < archive.length; offset += 4096)
    yield archive.subarray(offset, offset + 4096);
}

async function collectArchive(output) {
  const parts = [];
  let bytes = 0;
  for await (const chunk of output) {
    bytes += chunk.length;
    assert.ok(bytes <= maximumArchiveBytes);
    parts.push(Buffer.from(chunk));
  }
  return Buffer.concat(parts);
}

/** Independent streaming yauzl validation has a bounded archive buffer and no extracted files. */
async function validateArchive(archive, corpus) {
  const reader = nativeStreamingZip(),
    hash = createHash('sha256');
  let entries = 0,
    bytes = 0;
  for await (const entry of reader.iterateZip(archiveChunks(archive))) {
    assert.equal(++entries, 1);
    assert.equal(entry.path, compressionFixture.first);
    assert.equal(entry.sizeBytes, corpus.bytes);
    for await (const chunk of entry.data) {
      bytes += chunk.length;
      assert.ok(bytes <= corpus.bytes);
      hash.update(chunk);
    }
  }
  assert.equal(entries, 1);
  assert.equal(bytes, corpus.bytes);
  assert.equal(hash.digest('hex'), corpus.digest);
}

async function createPressure(service, corpus) {
  const input = observedSource(plainChunks(corpus)),
    parts = [];
  const began = performance.now();
  let firstOutputByteMs = null,
    compressedBytes = 0,
    hold;
  try {
    for await (const chunk of service.createZip([
      { path: compressionFixture.first, data: input.stream },
    ])) {
      if (!chunk.length) continue;
      firstOutputByteMs ??= performance.now() - began;
      compressedBytes += chunk.length;
      assert.ok(compressedBytes <= maximumArchiveBytes);
      parts.push(Buffer.from(chunk));
      if (!hold && compressedBytes >= 65536 && input.state.bytes > 0) {
        assert.ok(input.state.bytes < corpus.bytes && !input.state.retired);
        hold = await producerPlateau(input.state, corpus.bytes / 4096);
        assert.ok(input.state.bytes < corpus.bytes);
      }
    }
    const streamElapsedMs = performance.now() - began;
    assert.ok(
      hold && hold.observedConsumerHoldMs >= 50,
      `The observed ZIP consumer hold must reach 50 ms; observed ${hold?.observedConsumerHoldMs ?? 'missing'} ms`,
    );
    assert.equal(input.state.bytes, corpus.bytes);
    assert.equal(input.state.pulls, corpus.bytes / 4096);
    assert.equal(input.state.retired, true);
    const archive = Buffer.concat(parts);
    parts.length = 0;
    const validating = performance.now();
    await validateArchive(archive, corpus);
    return {
      operation: 'createZip',
      uncompressedBytes: corpus.bytes,
      compressedBytes,
      firstOutputByteMs,
      streamElapsedMs,
      validationMs: performance.now() - validating,
      compressionRatio: corpus.bytes / compressedBytes,
      outputBytesPerSecondIncludingHold: (compressedBytes * 1000) / streamElapsedMs,
      producer: { ...input.state },
      ...hold,
      observedOwnedQueueBytes: input.state.observedPeakQueueBytes,
      ownedValidationArchiveBytes: archive.length,
      plaintextCollected: false,
      filesWritten: 0,
      completeContentVerified: true,
      opaqueCodecBufferBytes: null,
    };
  } finally {
    await input.retire();
  }
}

async function iteratePressure(service, corpus) {
  const preparation = performance.now();
  const fixed = nativeStreamingZip({ fixedTimestamp });
  const archive = await collectArchive(
    fixed.createZip([{ path: compressionFixture.first, data: plainChunks(corpus) }]),
  );
  await validateArchive(archive, corpus);
  const fixturePreparationMs = performance.now() - preparation;
  const input = observedSource(archiveChunks(archive)),
    hash = createHash('sha256');
  const began = performance.now();
  let firstEntryMs = null,
    firstOutputByteMs = null,
    bytes = 0,
    entryCount = 0,
    output,
    hold;
  try {
    for await (const entry of service.iterateZip(input.stream)) {
      assert.equal(++entryCount, 1);
      firstEntryMs ??= performance.now() - began;
      assert.equal(input.state.retired, true);
      assert.equal(input.state.bytes, archive.length);
      assert.equal(entry.path, compressionFixture.first);
      assert.equal(entry.sizeBytes, corpus.bytes);
      output = observedSource(entry.data);
      for await (const chunk of output.stream) {
        firstOutputByteMs ??= performance.now() - began;
        bytes += chunk.length;
        assert.ok(bytes <= corpus.bytes);
        hash.update(chunk);
        if (!hold && bytes >= 65536) {
          assert.ok(output.state.bytes < corpus.bytes && !output.state.retired);
          hold = await producerPlateau(output.state, Number.MAX_SAFE_INTEGER);
          assert.ok(output.state.bytes < corpus.bytes);
        }
      }
      assert.equal(output.state.retired, true);
      await output.retire();
    }
    assert.equal(entryCount, 1);
    assert.equal(bytes, corpus.bytes);
    assert.equal(hash.digest('hex'), corpus.digest);
    assert.ok(
      hold && hold.observedConsumerHoldMs >= 50,
      `The observed ZIP consumer hold must reach 50 ms; observed ${hold?.observedConsumerHoldMs ?? 'missing'} ms`,
    );
    const streamElapsedMs = performance.now() - began;
    return {
      operation: 'iterateZip',
      uncompressedBytes: bytes,
      compressedBytes: archive.length,
      firstEntryMs,
      firstOutputByteMs,
      streamElapsedMs,
      fixturePreparationMs,
      inputFullyBufferedBeforeFirstEntry: true,
      inputArchiveSha256: createHash('sha256').update(archive).digest('hex'),
      ownedFixtureArchiveBytes: archive.length,
      observedInputQueueBytes: input.state.observedPeakQueueBytes,
      observedOutputQueueBytes: output.state.observedPeakQueueBytes,
      outputBoundaryProducer: { ...output.state },
      ...hold,
      outputBytesPerSecondIncludingHold: (bytes * 1000) / streamElapsedMs,
      pressureScope:
        'Observed facade-output boundary and harness queue only; opaque upstream buffers are unknown',
      plaintextCollected: false,
      filesWritten: 0,
      completeContentVerified: true,
      opaqueCodecBufferBytes: null,
    };
  } finally {
    if (output) await output.retire();
    await input.retire();
  }
}

/** Separate untimed probes preserve every existing production byte, expansion and deadline limit. */
export async function compressionZipPressureProbes(service, smallFixture) {
  const corpus = pressureCorpus();
  assert.equal(corpus.bytes, 8388608);
  const createZip = await createPressure(service, corpus);
  await compressionZipOperation(service, 'createZip', smallFixture);
  await compressionZipOperation(service, 'iterateZip', smallFixture);
  const iterateZip = await iteratePressure(service, corpus);
  await compressionZipOperation(service, 'createZip', smallFixture);
  await compressionZipOperation(service, 'iterateZip', smallFixture);
  return {
    createZip,
    iterateZip,
    publicLaneHealthyAfterEachProbe: true,
    nativeHarnessLifetimeQueue: nativeZipQueueObservations(service),
    lifecycleIncludesFixtureEncodingAndValidation: true,
    exactTotalMemoryOrStandaloneCodecCostClaim: false,
  };
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runPureComparison } from './pure-comparison.mjs';

const args = process.argv.slice(2);
assert.ok(
  args.length === 3 && args[0] === '--smoke',
  'Use --smoke with file bytes and a fresh absolute external report directory',
);
assert.ok(/^[1-9][0-9]*$/.test(args[1]), 'File bytes must be a decimal integer');
const fileBytes = Number(args[1]);
assert.ok(
  Number.isSafeInteger(fileBytes) && fileBytes >= 65537 && fileBytes <= 1073741824,
  'File bytes must be an integer from 65537 to 1073741824',
);
assert.equal(
  process.env.ARKENIVA_UPLOAD_BENCHMARK_DISPOSABLE,
  '1',
  'Large upload smoke requires an explicitly disposable measurement environment',
);
const fixture = {
  marker: 'owned-upload-content-π',
  note: 'owned-upload-field-€',
  sampleMultipart: true,
  fileBytes,
};
async function sourceDigests() {
  const result = {};
  for (const name of [
    'upload-large.mjs',
    'upload-large-worker.mjs',
    'upload-adapter.mjs',
    'upload-workload.mjs',
    'upload-source.mjs',
  ]) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe large-upload benchmark source',
    );
    try {
      result['tools/benchmark/' + name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  return result;
}
const sourceFilesSha256 = await sourceDigests();
await runPureComparison(
  {
    scenarioId: 'upload-large-file-streaming-probe',
    observeCoordinatorResources: true,
    fixture,
    privacyValues: [fixture.marker, fixture.note, 'owned.bin', 'empty.bin', '127.0.0.1'],
    privacyField: 'inputOccurrences',
    worker: new URL('./upload-large-worker.mjs', import.meta.url),
    superviseProcessTree: true,
    profileTimeoutMs: 120000,
    inputs: {
      sourceFilesSha256,
      nativeBackend: 'Fastify and native multipart streaming parser',
      fileBytes,
      requestsPerProfile: 12,
      verificationRequestsPerProfile: 2,
      verificationFileBytes: Buffer.byteLength(fixture.marker) * 4096,
      filesPerRequest: 2,
      sourceChunkBytesMaximum: 8192,
      sourceHighWaterMarkBytes: 16384,
      clientHighWaterMarkBytes: 4096,
      sinkHighWaterMarkBytes: 4096,
      concurrency: 1,
      samplingSupported: true,
      sampledRequestsPerProfile: 10,
      warmupRequestsPerProfile: 0,
      measuredScenario:
        'Requested main file, ordered UTF8 field and empty second file with a cooperative SHA256 sink',
    },
    observationCoverage:
      'Ten actual single-pass large-file HTTP multipart transfers per profile after two small protocol checks. Independent consumed SHA256/byte counters, bounded pattern source, real write/drain waits, observed source/client/sink queues and physical source/socket/sink completion. Every profile preloads the framework adapter modules, including BASELINE. The expected-digest setup prepass precedes the worker measurement window and remains in the separate whole supervised process-tree scope. Shared measured-window heap/RSS/CPU/GC observations retain their declared scopes. Actual SDK exports exclude payload and field values.',
    limitations:
      'Bounded closed-loop large-file streaming and sampled memory probe, not a 60/180-second campaign, calibrated memory budget, statistical comparison or release gate. Explicitly public owned route; no authentication, production storage or durability claim. Native parser limits match the valid corpus but omit framework HTTP-body, metadata, admission and lifecycle policy; rejection policies are not equivalent. Sampled memory may miss short peaks, opaque parser/kernel buffers remain unknown, and a small-file run does not prove 1 GiB behavior. STANDARD/DETAILED force diagnostic samplingRatio1. No five repeated campaigns or one-hour soak claim.',
  },
  ['--smoke', args[2]],
);
assert.deepEqual(
  await sourceDigests(),
  sourceFilesSha256,
  'Large-upload benchmark sources changed during comparison',
);

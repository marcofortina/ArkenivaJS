// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile, realpath } from 'node:fs/promises';
import { resolve, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runPureComparison } from './pure-comparison.mjs';
import { compressionZipFixture, compressionZipPrivateValues } from './compression-zip-workload.mjs';

const args = process.argv.slice(2);
assert.ok(
  args.length === 2 && ['--verify', '--smoke'].includes(args[0]),
  'Use --verify or --smoke OUTPUT',
);
const measured = args[0] === '--smoke';
if (measured)
  assert.equal(
    process.env.ARKENIVA_COMPRESSION_BENCHMARK_DISPOSABLE,
    '1',
    'ZIP sampling requires an explicitly disposable runner',
  );
const requested = resolve(args[1]);
assert.equal(args[1], requested, 'The ZIP report path must be absolute and normalized');
const directory = resolve(await realpath(dirname(requested)), basename(requested));
const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  names = [
    'pnpm-lock.yaml',
    'tools/benchmark/package.json',
    ...[
      'compression-zip',
      'compression-zip-worker',
      'compression-zip-native',
      'compression-zip-workload',
      'compression-zip-pressure',
      'compression-workload',
    ].map((name) => 'tools/benchmark/' + name + '.mjs'),
    ...['index', 'contracts', 'settings', 'runtime', 'zip', 'gzip'].map(
      (name) => 'packages/data-compression/src/' + name + '.ts',
    ),
  ],
  hashes = async () =>
    Object.fromEntries(
      await Promise.all(
        names.map(async (name) => [
          name,
          createHash('sha256')
            .update(await readFile(resolve(root, name)))
            .digest('hex'),
        ]),
      ),
    ),
  sourceFilesSha256 = await hashes(),
  fixture = compressionZipFixture();
const report = await runPureComparison(
  {
    scenarioId: 'zip-validated-stream-comparison',
    observeCoordinatorResources: measured,
    superviseProcessTree: true,
    fixture: {
      archiveBase64: Buffer.from(fixture.archive).toString('base64'),
      archiveSha256: fixture.archiveSha256,
    },
    privacyValues: [
      ...compressionZipPrivateValues,
      Buffer.from(fixture.archive).toString('base64'),
    ],
    privacyField: 'inputOccurrences',
    worker: new URL('./compression-zip-worker.mjs', import.meta.url),
    inputs: {
      operations: ['createZip', 'iterateZip'],
      nativeBackend: 'fflate0.8.3 streaming Zip/ZipDeflate and yauzl3.4.0',
      archiveBytes: fixture.archive.length,
      archiveSha256: fixture.archiveSha256,
      fixedEntries: 2,
      samplesPerOperation: measured ? 100 : null,
      warmupCallbacksPerOperation: measured ? 20 : null,
      traceSamplingRatio: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
      concurrency: 1,
      largePressureSupported: true,
      pressureProbeUncompressedBytesPerOperation: measured ? 8388608 : null,
      pressureConsumerHoldMs: measured ? 50 : null,
      sourceFilesSha256,
    },
    observationCoverage:
      'Completed ZIP creation and extraction with actual first byte, first entry, exact bytes, content digests and input retirement. Independent yauzl content checks follow creation stream timing; outer samples include validation. Real SDK STANDARD0.1 and DETAILED1 profiles, supervised lifecycle resources and private-corpus checks.',
    limitations:
      'Fixed approved corpus only; the native reference omits complete facade safety/admission policy. Separate8MiB pressure probes include fixture encoding, bounded compressed-archive validation buffers and consumer holds in lifecycle resources. ZIP iteration buffers a bounded archive before its first entry; its pressure observation covers the facade-output boundary and owned Readable queue. Opaque codec buffers and exact RSS peaks remain unknown. No calibrated overhead, five repetitions or one-hour soak claim.',
  },
  [args[0], directory],
);
assert.deepEqual(
  await hashes(),
  sourceFilesSha256,
  'ZIP comparison sources changed during execution',
);
await writeFile(
  resolve(directory, 'source-integrity.json'),
  JSON.stringify(
    { sourceFilesSha256, unchangedAfterExecution: true, releaseGate: false },
    null,
    2,
  ) + '\n',
  { mode: 0o600, flag: 'wx' },
);
assert.equal(report.releaseGate, false);

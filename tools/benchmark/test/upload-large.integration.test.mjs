// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

const execute = promisify(execFile),
  script = fileURLToPath(new URL('../upload-large.mjs', import.meta.url));

async function refused(args, directory, disposable = '1') {
  await assert.rejects(
    execute(process.execPath, [script, ...args], {
      env: { ...process.env, ARKENIVA_UPLOAD_BENCHMARK_DISPOSABLE: disposable },
      timeout: 10000,
      maxBuffer: 1048576,
    }),
    (error) => error.code === 1,
  );
  await assert.rejects(access(directory), { code: 'ENOENT' });
}

test('Large upload CLI refuses malformed or out-of-range sizes before writing', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-upload-large-invalid-'));
  try {
    for (const size of ['65536', '1073741825', '9007199254740993', '1e6', '1.5', '-1', '01']) {
      const output = join(directory, 'size-' + size);
      await refused(['--smoke', size, output], output);
    }
    const output = join(directory, 'verify');
    await refused(['--verify', '1048576', output], output);
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Large upload CLI requires disposable authorization before writing', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-upload-large-environment-'));
  try {
    const output = join(directory, 'report');
    await refused(['--smoke', '1048576', output], output, '');
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Large upload CLI preserves existing output and refuses relative paths', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-upload-large-output-'));
  try {
    const sentinel = join(directory, 'sentinel');
    await writeFile(sentinel, 'owned existing evidence');
    await assert.rejects(
      execute(process.execPath, [script, '--smoke', '1048576', directory], {
        env: { ...process.env, ARKENIVA_UPLOAD_BENCHMARK_DISPOSABLE: '1' },
        timeout: 10000,
        maxBuffer: 1048576,
      }),
      (error) => error.code === 1,
    );
    assert.equal(await readFile(sentinel, 'utf8'), 'owned existing evidence');
    assert.deepEqual(await readdir(directory), ['sentinel']);
    await refused(
      ['--smoke', '1048576', './upload-large-forbidden-output'],
      join(directory, 'unused'),
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(
  'Large multipart profiles reconcile one MiB streaming with actual SDK and physical retirement',
  { timeout: 490000, skip: process.env.ARKENIVA_UPLOAD_BENCHMARK_DISPOSABLE !== '1' },
  async () => {
    const requested = process.env.ARKENIVA_UPLOAD_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-upload-large-smoke-'))
          : undefined,
      directory = requested === undefined ? temporary : join(requested, 'large');
    try {
      if (requested !== undefined) {
        assert.ok(isAbsolute(requested));
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url))),
          retained = resolve(directory);
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      const output = join(directory, 'report'),
        fileBytes = 1048576;
      await execute(process.execPath, [script, '--smoke', String(fileBytes), output], {
        timeout: 485000,
        maxBuffer: 1048576,
      });
      const reportFile = join(output, 'report.json'),
        encoded = await readFile(reportFile, 'utf8'),
        report = JSON.parse(encoded);
      assert.equal((await stat(reportFile)).mode & 0o777, 0o600);
      assert.equal(report.scenarioId, 'upload-large-file-streaming-probe');
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.releaseGate, false);
      assert.equal(report.profileTimeoutMs, 120000);
      assert.equal(report.inputs.fileBytes, fileBytes);
      assert.equal(report.inputs.requestsPerProfile, 12);
      assert.equal(report.inputs.verificationRequestsPerProfile, 2);
      assert.equal(report.inputs.sampledRequestsPerProfile, 10);
      assert.equal(report.inputs.warmupRequestsPerProfile, 0);
      assert.deepEqual(
        Object.keys(report.inputs.sourceFilesSha256).sort(),
        [
          'upload-large.mjs',
          'upload-large-worker.mjs',
          'upload-adapter.mjs',
          'upload-workload.mjs',
          'upload-source.mjs',
        ]
          .map((name) => 'tools/benchmark/' + name)
          .sort(),
      );
      for (const digest of Object.values(report.inputs.sourceFilesSha256))
        assert.match(digest, /^[a-f0-9]{64}$/);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.doesNotMatch(
        encoded,
        /owned-upload-content|owned-upload-field|owned\.bin|empty\.bin|127\.0\.0\.1/,
      );
      assert.deepEqual(report.records.map((row) => row.mode).sort(), [
        'BASELINE',
        'DETAILED',
        'FRAMEWORK',
        'STANDARD',
      ]);
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.equal(row.verification.completedRequests, 2);
        assert.equal(row.verification.emptyFileVerified, true);
        assert.equal(row.verification.fragmentedUtf8, true);
        assert.equal(row.records.length, 1);
        const record = row.records[0],
          completion = row.completion;
        assert.equal(record.operation, 'streamedMultipart');
        assert.equal(record.sampleCount, 10);
        assert.equal(record.warmupIterations, 0);
        assertRawLatencySamples(record);
        assert.equal(completion.sampledRequests, 10);
        assert.equal(completion.warmupRequests, 0);
        assert.equal(completion.checkedRequests, 10);
        assert.equal(completion.independentlyConsumedFiles, 20);
        assert.equal(completion.independentlyConsumedParts, 30);
        assert.equal(completion.consumedFileBytes, fileBytes * 10);
        assert.equal(completion.consumedFieldBytes, Buffer.byteLength('owned-upload-field-€') * 10);
        assert.equal(completion.measurements.length, 10);
        assert.ok(completion.emittedHttpBodyBytes > completion.consumedFileBytes);
        assert.equal(
          completion.frameworkObservedHttpBodyBytes,
          row.mode === 'BASELINE' ? null : completion.emittedHttpBodyBytes,
        );
        assert.equal(completion.opaqueParserAndKernelBufferBytes, null);
        assert.equal(
          completion.emittedHttpBodyBytes,
          completion.measurements.reduce((total, item) => total + item.emittedBodyBytes, 0),
        );
        assert.equal(
          completion.observedDrainWaits,
          completion.measurements.reduce((total, item) => total + item.drainWaits, 0),
        );
        for (const item of completion.measurements) {
          assert.equal(item.fileBytes, fileBytes);
          assert.equal(item.digestsVerified, true);
          assert.equal(item.sourceRetired, true);
          assert.equal(item.connectionClosed, true);
          assert.equal(item.closedSinks, 2);
          assert.ok(item.firstFileByteMs >= 0);
          assert.ok(item.firstResponseByteMs >= item.firstFileByteMs);
          assert.ok(item.elapsedMs >= item.firstResponseByteMs);
          assert.ok(item.fileBytesPerSecond > 0);
          assert.ok(item.httpBodyBytesPerSecond > item.fileBytesPerSecond);
          assert.ok(item.drainWaits > 0 && item.drainWaitMs >= 0);
          assert.ok(item.sourcePeakQueuedBytes <= 24576);
          assert.ok(item.largestSourceChunkBytes <= 24576);
          assert.ok(item.sinkChunks > 0 && item.sinkPeakQueuedBytes > 0);
        }
        for (const name of ['rssBefore', 'peakRss', 'heapBefore', 'peakHeap'])
          assert.ok(
            Number.isFinite(row.resource.memoryBytes[name]) && row.resource.memoryBytes[name] > 0,
          );
        assert.ok(row.resource.memoryBytes.peakRss >= row.resource.memoryBytes.rssBefore);
        assert.ok(row.resource.memoryBytes.peakHeap >= row.resource.memoryBytes.heapBefore);
        assert.ok(row.resource.gcCount >= 0 && row.resource.gcDurationMs >= 0);
        assert.equal(row.resource.gcDelivery.observerDisconnected, true);
        const resource = row.processTreeResource;
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
        assert.equal(resource.rssReadQuality.allObservedReadsAccessible, true);
        assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
        assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
        assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
        if (row.quality)
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(row.quality[key], 0);
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

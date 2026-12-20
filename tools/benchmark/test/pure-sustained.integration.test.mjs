// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { captureFile } from '../../../scripts/file-capture.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { runPureComparison } from '../pure-comparison.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

test('Undeclared and malformed sustained selections fail before output allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-pure-invalid-'));
  try {
    const output = join(directory, 'reports'),
      args = [
        '--sustained-smoke',
        '--operation',
        'uuidV4',
        '--rate',
        '5',
        '--batch',
        '8',
        '--output',
        output,
      ];
    await assert.rejects(runPureComparison({}, args), /no declared sustained operations/);
    const definition = { sustainedOperations: ['uuidV4'] };
    for (const invalid of [
      args.map((value) => (value === 'uuidV4' ? 'unknown' : value)),
      args.map((value) => (value === '5' ? '05' : value)),
      args.slice(0, -1),
    ])
      await assert.rejects(runPureComparison(definition, invalid));
    await assert.rejects(stat(output), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(
  'Four actual identifier profiles retain qualified batch windows and private source bindings',
  {
    timeout: 90000,
    skip: process.env.ARKENIVA_PURE_SUSTAINED_DISPOSABLE !== '1',
  },
  async (t) => {
    const requested = process.env.ARKENIVA_PURE_SUSTAINED_TEST_DIRECTORY,
      temporary =
        requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-pure-sustained-')) : undefined,
      output = requested ?? join(temporary, 'reports');
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../identifiers.mjs', import.meta.url)),
          '--sustained-smoke',
          '--operation',
          'uuidV4',
          '--rate',
          '5',
          '--batch',
          '8',
          '--output',
          output,
        ],
        { timeout: 80000, maxBuffer: 65536 },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.releaseGate, false);
      assert.equal(report.repetitions, 1);
      assert.equal(report.inputs.tinybenchUsed, false);
      assert.equal(report.inputs.timingEngine, 'monotonic-fixed-offer-batches');
      assert.equal(report.sustained.samplingRatioStandard, 0.1);
      assert.equal(report.sustained.samplingRatioDetailed, 1);
      assert.equal(report.sustained.individualOperationTailLatencyObserved, false);
      assert.equal(report.collector.identifierOccurrences, 0);
      // Pure helper calls deliberately add no artificial per-call telemetry.
      assert.ok(Number.isSafeInteger(report.collector.receivedBodies));
      assert.ok(report.collector.receivedBodies >= 0);
      assert.equal(report.records.length, 4);
      assert.deepEqual(report.records.map((row) => row.mode).sort(), [
        'BASELINE',
        'DETAILED',
        'FRAMEWORK',
        'STANDARD',
      ]);
      assert.deepEqual(
        Object.keys(report.sourceFilesSha256).sort(),
        [
          'coordinator-resources.mjs',
          'csrf-policy.mjs',
          'gc-observer.mjs',
          'http-analysis.mjs',
          'mfa-privacy.mjs',
          'mfa-resources.mjs',
          'pure-collector.mjs',
          'pure-comparison.mjs',
          'pure-sustained-policy.mjs',
          'pure-sustained.mjs',
          'pure-worker-failure.mjs',
          'pure-worker.mjs',
        ]
          .map((name) => 'tools/benchmark/' + name)
          .sort(),
      );
      assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
      for (const [name, digest] of Object.entries(report.sourceFilesSha256))
        assert.equal(
          digest,
          createHash('sha256')
            .update(
              await readFile(
                new URL('../' + name.slice('tools/benchmark/'.length), import.meta.url),
              ),
            )
            .digest('hex'),
        );
      const noIdentifiers = (text) =>
        assert.equal(
          /[a-f0-9]{8}-[a-f0-9]{4}-[47][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}/i.test(text),
          false,
        );
      noIdentifiers(encoded);
      const csv = await captureFile(
        join(output, 'batches.csv'),
        65536,
        'Missing private batch data',
      );
      assert.equal(csv.info.mode & 0o777n, 0o600n);
      const text = csv.bytes.toString('utf8');
      noIdentifiers(text);
      const [header, ...lines] = text.trimEnd().split('\n');
      assert.equal(
        header,
        'mode,operation,measured,releaseGate,batch,operationsPerBatch,innerBatchMs,endToEndBatchMs',
      );
      assert.equal(lines.length, 40);
      let index = 0;
      for (const {
        mode,
        records: [record],
      } of report.records)
        for (const [offset, value] of record.rawLatency.values.entries())
          assert.equal(
            lines[index++],
            [
              mode,
              'uuidV4',
              false,
              false,
              offset + 1,
              8,
              value,
              record.loadProfile.rawLatencyMs[offset],
            ].join(','),
          );
      for (const profile of report.records) {
        checkCoordinatorResource(profile.coordinatorResource);
        assert.equal(profile.verification.checkedFreshIdentifiers, 200);
        assert.equal(profile.records.length, 1);
        if (['STANDARD', 'DETAILED'].includes(profile.mode)) {
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(profile.quality[key], 0);
        } else assert.equal(profile.quality, null);
        const record = profile.records[0];
        qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize: 8, seconds: 2 });
        assert.equal(record.operation, 'uuidV4');
        assert.equal(record.sampleCount, 10);
        assert.equal(record.helperCalls, 80);
        assert.equal(record.warmupHelperCalls, 40);
        assert.equal(record.warmupBatchCount, 5);
        assert.equal(record.rawLatency.unit, 'batch-milliseconds');
        assert.deepEqual(
          record.rawLatency.values,
          record.loadProfile.innerBatchObservations.map((row) => row.innerElapsedMs),
        );
        assert.equal(record.individualOperationTailLatencyObserved, false);
        for (const [phase, seconds] of [
          ['warmup', 1],
          ['steady', 2],
        ]) {
          const path = join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
            raw = await readFile(path, 'utf8'),
            observation = JSON.parse(raw);
          noIdentifiers(raw);
          assert.equal((await stat(path)).mode & 0o777, 0o600);
          assert.equal(observation.validation, 'UNVERIFIED');
          assert.equal(observation.releaseGate, false);
          qualifyPureBatchOffers(observation.load, { rate: 5, batchSize: 8, seconds });
          assert.ok(observation.resource.rssBytes.max > 0);
          assert.ok(observation.resource.heapBytes.max > 0);
          if (phase === 'steady') assert.deepEqual(observation.load, record.loadProfile);
        }
      }
      t.diagnostic(
        JSON.stringify({
          profiles: 4,
          rawBatchSamples: 40,
          steadyHelperCalls: 320,
          warmupHelperCalls: 160,
          errors: 0,
          drops: 0,
          releaseGate: false,
        }),
      );
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

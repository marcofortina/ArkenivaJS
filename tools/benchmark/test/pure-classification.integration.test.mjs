// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { access, mkdir, mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir, totalmem } from 'node:os';
import { fileURLToPath } from 'node:url';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { runOrder } from '../http-analysis.mjs';

const cli = fileURLToPath(new URL('./fixtures/pure-classification-cli.mjs', import.meta.url));
for (const operation of ['--verify', '--smoke'])
  test(
    'Actual four-profile pure ' +
      operation +
      ' preserves execution independently from qualification',
    { timeout: 35000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-pure-classification-')),
        output = join(directory, 'report'),
        retirement = join(directory, 'retired'),
        sampled = operation === '--smoke';
      try {
        await mkdir(retirement, { mode: 0o700 });
        const before = Date.now();
        const child = await promisify(execFile)(
          process.execPath,
          [cli, operation, output, retirement],
          {
            timeout: 30000,
            maxBuffer: 1048576,
            env: { ...process.env, ARKENIVA_PRIVATE_TEST_VALUE: 'private-runner-marker' },
          },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded),
          summary = JSON.parse(child.stdout.trim());
        await assert.rejects(access(join(output, 'batches.csv')), { code: 'ENOENT' });
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.timed, sampled);
        assert.equal(report.releaseGate, false);
        assert.equal(summary.measured, false);
        assert.equal(summary.timed, sampled);
        assert.equal(summary.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.records.length, 4);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(!encoded.includes('private-runner-marker'));
        if (sampled) {
          const started = Date.parse(report.startedAt);
          assert.ok(started >= before && started <= Date.now());
          assert.equal(report.orderSeed, 137);
          assert.deepEqual(
            report.modeOrder,
            runOrder(1, report.orderSeed).map(({ mode }) => mode),
          );
          assert.deepEqual(
            report.modeOrder,
            report.records.map(({ mode }) => mode),
          );
          assert.equal(report.hardware.totalMemoryBytes, totalmem());
          if (process.platform === 'linux') {
            const status = await readFile('/proc/self/status', 'utf8');
            assert.equal(
              report.hardware.coordinatorCpuAffinity,
              status.match(/^Cpus_allowed_list:[ \t]*(.+)$/m)?.[1] ?? null,
            );
          }
          for (const [field, path] of [
            ['cpu0Governor', '/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'],
            ['cgroupCpuMax', '/sys/fs/cgroup/cpu.max'],
            ['cgroupMemoryMax', '/sys/fs/cgroup/memory.max'],
          ]) {
            const value =
              process.platform === 'linux'
                ? await readFile(path, 'utf8').then(
                    (text) => text.trim() || null,
                    () => null,
                  )
                : null;
            assert.equal(report.hardware[field], value);
          }
        } else {
          for (const field of ['startedAt', 'modeOrder', 'orderSeed'])
            assert.ok(!Object.hasOwn(report, field));
          assert.ok(!Object.hasOwn(report.hardware, 'coordinatorCpuAffinity'));
        }
        let callbacks = 0,
          samples = 0;
        for (const row of report.records) {
          assert.equal(row.classification, 'FUNCTIONAL_PROBE');
          assert.equal(row.measured, false);
          assert.equal(row.timed, sampled);
          assert.equal(row.releaseGate, false);
          assert.equal(row.completion.executionMeasure, sampled);
          assert.equal(row.completion.actualCalls, sampled ? 120 : 0);
          callbacks += row.completion.actualCalls;
          assert.equal(row.completion.lifetime.closeCalls, 1);
          assert.equal(row.records.length, sampled ? 1 : 0);
          if (sampled) {
            assert.equal(row.records[0].sampleCount, 100);
            assert.equal(row.records[0].warmupIterations, 20);
            assertRawLatencySamples(row.records[0]);
            samples += row.records[0].rawLatency.values.length;
            assert.equal(row.resource.gcDelivery.observerDisconnected, true);
            assert.equal(row.resource.gcDelivery.drainedEventLoopTurns, 2);
            for (const value of Object.values(row.resource.cpuDeltaMicros))
              assert.ok(Number.isFinite(value) && value >= 0);
          } else assert.equal(row.resource, null);
          if (row.quality) {
            for (const key of [
              'droppedSpans',
              'droppedMetrics',
              'exportFailures',
              'pendingSpans',
              'activeSpans',
            ])
              assert.equal(row.quality[key], 0);
            assert.equal(row.quality.spansStarted, row.quality.spansEnded);
            if (sampled) {
              assert.ok(row.quality.metricSeries > 0);
              assert.equal(row.quality.spansStarted, 120);
            }
          }
          const retired = JSON.parse(
            await readFile(join(retirement, row.mode.toLowerCase() + '.json'), 'utf8'),
          );
          assert.deepEqual(retired, { mode: row.mode, calls: sampled ? 120 : 0, closeCalls: 1 });
        }
        assert.equal(callbacks, sampled ? 480 : 0);
        assert.equal(samples, sampled ? 400 : 0);
        const collector = JSON.parse(await readFile(join(retirement, 'collector.json'), 'utf8'));
        assert.equal(collector.accepted, true);
        assert.ok(collector.statuses.every((value) => value === 200));
        if (sampled) assert.ok(collector.statuses.length >= 4);
        assert.equal((await stat(output)).mode & 0o777, 0o700);
        assert.equal((await stat(join(output, 'report.json'))).mode & 0o777, 0o600);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

for (const failure of ['callback', 'capacity', 'privacy'])
  test(
    'Functional classification never bypasses the actual ' + failure + ' rejection',
    { timeout: 35000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-pure-refused-')),
        output = join(directory, 'report'),
        retirement = join(directory, 'retired');
      try {
        await mkdir(retirement, { mode: 0o700 });
        await assert.rejects(
          promisify(execFile)(process.execPath, [cli, '--smoke', output, retirement, failure], {
            timeout: 30000,
            maxBuffer: 1048576,
          }),
          (error) => {
            assert.equal(error.code, 1);
            assert.equal(error.killed, false);
            assert.equal(error.signal, null);
            return true;
          },
        );
        await assert.rejects(access(join(output, 'report.json')), { code: 'ENOENT' });
        const collector = JSON.parse(await readFile(join(retirement, 'collector.json'), 'utf8'));
        assert.equal(collector.accepted, false);
        const receipts = await Promise.all(
          (await readdir(retirement))
            .filter((name) => name !== 'collector.json')
            .map(async (name) => JSON.parse(await readFile(join(retirement, name), 'utf8'))),
        );
        assert.ok(receipts.length > 0);
        assert.ok(receipts.every((receipt) => receipt.closeCalls === 1));
        if (failure === 'capacity') assert.ok(receipts.every((receipt) => receipt.calls === 0));
        else if (failure === 'callback') assert.equal(receipts.at(-1).calls, 1);
        else
          assert.ok(
            collector.statuses.includes(500),
            'An actual collector refusal must cause the privacy failure',
          );
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

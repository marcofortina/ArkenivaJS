// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { quantile } from '../http-analysis.mjs';
import { startRoutingSustainedFixture } from '../routing-sustained-fixture.mjs';
import { runRoutingLookupWorker } from '../routing-lookup-worker.mjs';

const execute = promisify(execFile),
  cli = fileURLToPath(new URL('../routing-lookup.mjs', import.meta.url));

for (const lookupsPerBatch of [256, 1])
  test(
    `Lookup ${lookupsPerBatch === 1 ? 'individual' : 'batch'} sampling retains real latencies, exact authority-safe work and physical retirement`,
    { timeout: 200000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-lookup-')),
        output = join(directory, 'observations');
      try {
        await execute(
          process.execPath,
          [cli, lookupsPerBatch === 1 ? '--sample-individual' : '--sample', '--output', output],
          {
            timeout: 190000,
            maxBuffer: 1048576,
            env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
          },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.classification, 'BOUNDED_MICROBENCHMARK');
        assert.equal(report.measured, true);
        assert.equal(report.timed, true);
        assert.equal(report.releaseGate, false);
        assert.equal(report.sampleCount, 12000);
        assert.equal(report.measuredLookupCalls, 12000 * lookupsPerBatch);
        assert.equal(report.warmupLookupCalls, 1200 * lookupsPerBatch);
        assert.equal(report.loadProfile.lookupsPerBatch, lookupsPerBatch);
        assert.equal(
          report.loadProfile.kind,
          lookupsPerBatch === 1
            ? 'finite-synchronous-individual-lookups'
            : 'finite-synchronous-lookup-batches',
        );
        assert.equal(report.unmeasuredControlLookups, 12);
        assert.equal(report.lookupBudgetAcceptance, false);
        assert.equal(report.sufficientlyRepeated, false);
        assert.equal(report.variance, null);
        assert.equal(report.ownedFixtureCleanupComplete, true);
        assert.doesNotMatch(
          encoded,
          /Bearer |owned-routing-(?:north|south)-row|private-scale-implementation|eyJ[A-Za-z0-9_-]+\./,
        );
        assert.deepEqual(
          report.observations.map((row) => row.bindings),
          [1, 100, 10000],
        );
        assert.equal(new Set(report.observations.map((row) => row.workerPid)).size, 3);
        for (const observation of report.observations) {
          const raw = JSON.parse(
            await readFile(join(output, 'bindings-' + observation.bindings + '.json'), 'utf8'),
          );
          assert.deepEqual(raw.rows, observation.rows);
          assert.deepEqual(raw.sourceFilesSha256, report.sourceFilesSha256);
          assert.equal(observation.accepted, true);
          assert.equal(observation.cleanupComplete, true);
          assert.equal(observation.observations.handlerCalls, 0);
          assert.equal(observation.observations.providerLoads, 1);
          assert.equal(observation.observations.nativeIndexEntries, observation.bindings);
          assert.equal(observation.processTreeResource.allChildrenWaited, true);
          assert.equal(observation.processTreeResource.remainingOwnedProcesses, 0);
          for (const row of observation.rows) {
            assert.equal(row.accepted, true);
            assert.equal(row.rawLatencyAvailable, true);
            assert.equal(row.resultState, 'completed');
            assert.equal(row.sampleCount, 1000);
            assert.equal(row.counts.callbacks, 1100);
            assert.equal(row.lookupsPerBatch, lookupsPerBatch);
            assert.equal(row.counts.lookups, 1100 * lookupsPerBatch);
            assert.equal(row.counts.matched, 1100 * lookupsPerBatch);
            const raw =
              lookupsPerBatch === 1 ? row.rawLatencyMsPerLookup : row.rawLatencyMsPerBatch;
            assert.equal(raw.length, 1000);
            assert.equal(row.latency.p50, quantile(raw, 0.5));
            assert.equal(row.latency.p95, quantile(raw, 0.95));
            assert.equal(row.latency.p99, quantile(raw, 0.99));
            assert.equal(row.latency.max, Math.max(...raw));
            if (lookupsPerBatch === 1) {
              assert.equal(row.rawLatencyMsPerBatch, null);
              assert.equal(row.latency.unit, 'milliseconds-per-lookup');
              assert.deepEqual(row.latency.individualLookupPercentiles, {
                p50: quantile(raw, 0.5),
                p95: quantile(raw, 0.95),
                p99: quantile(raw, 0.99),
                max: Math.max(...raw),
              });
            } else {
              assert.equal(row.rawLatencyMsPerLookup, null);
              assert.equal(row.latency.individualLookupPercentiles, null);
              assert.equal(row.latency.unit, 'milliseconds-per-256-lookup-batch');
            }
            assert.ok(
              Number.isFinite(row.taskThroughputBatchesPerSecond) &&
                row.taskThroughputBatchesPerSecond > 0,
            );
            assert.equal(row.resource.gcDelivery.observerDisconnected, true);
            assert.ok(
              row.resource.cpuDeltaMicros.user >= 0 && row.resource.cpuDeltaMicros.system >= 0,
            );
          }
        }
        for (const name of await readdir(output))
          assert.equal((await stat(join(output, name))).mode & 0o777, 0o600);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

test(
  'Lookup sampling refuses unsafe evidence paths, absent authorization and extra options before allocation',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-lookup-denied-'));
    try {
      for (const [args, authorized] of [
        [['--sample', '--output', join(directory, 'unauthorized')], false],
        [['--sample-individual', '--output', join(directory, 'unauthorized-individual')], false],
        [['--sample', '--output', 'relative'], true],
        [['--sample', '--output', join(directory, 'extra'), '--bindings', '100'], true],
        [
          [
            '--sample',
            '--output',
            fileURLToPath(new URL('../../forbidden-lookup-output', import.meta.url)),
          ],
          true,
        ],
      ])
        await assert.rejects(
          execute(process.execPath, [cli, ...args], {
            timeout: 5000,
            maxBuffer: 65536,
            env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: authorized ? '1' : '' },
          }),
        );
      assert.deepEqual(await readdir(directory), []);
      const existing = join(directory, 'existing');
      await writeFile(existing, 'preserve');
      await assert.rejects(
        execute(process.execPath, [cli, '--sample', '--output', existing], {
          timeout: 5000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
        }),
      );
      assert.equal(await readFile(existing, 'utf8'), 'preserve');
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'A rejected genuine token cannot begin lookup sampling and still retires its application',
  { timeout: 30000 },
  async () => {
    const authority = await startRoutingSustainedFixture();
    try {
      const result = await runRoutingLookupWorker({
        nodeVersion: process.version,
        bindings: 1,
        fixture: { ...authority.fixture, token: authority.fixture.invalidToken },
      });
      assert.equal(result.accepted, false);
      assert.equal(result.cleanupComplete, true);
      assert.equal(result.failureStage, 'setup');
      assert.equal(result.measured, false);
      assert.equal(result.timed, false);
      assert.equal(result.unmeasuredControlLookups, 0);
      assert.deepEqual(result.rows, []);
    } finally {
      await authority.close();
    }
    await assert.rejects(stat(authority.fixture.privateKeyFile), { code: 'ENOENT' });
  },
);

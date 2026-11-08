// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import {
  startRoutingSustainedFixture,
  routingSustainedPrivateValues,
} from '../routing-sustained-fixture.mjs';
import {
  createRestBaseline,
  verifyRestBaseline,
  restBaselineCycle,
} from '../routing-rest-baseline-workload.mjs';

const execute = promisify(execFile),
  cli = fileURLToPath(new URL('../routing-rest-baseline.mjs', import.meta.url));

test(
  'Public REST verifies real signed scope/tenant/row policy and TLS before application effects',
  { timeout: 30000 },
  async () => {
    const authority = await startRoutingSustainedFixture(),
      directory = await mkdtemp(join(tmpdir(), 'arkenivajs-rest-policy-'));
    let server;
    try {
      server = await createRestBaseline(authority.fixture, 'REST_OFF', directory);
      const checked = await verifyRestBaseline(server, authority.fixture);
      assert.equal(checked.deniedBeforeHandler, 9);
      assert.equal(checked.tlsDenialsBeforeHandler, 2);
      assert.equal(checked.dispatcherEndpointsAbsent, true);
      for (const tenant of [0, 1]) await restBaselineCycle(server, authority.fixture, tenant);
      assert.deepEqual(server.stats(), { north: 4, south: 2, status: 0, denied: 0 });
      assert.equal(server.meterFile, null);
      assert.equal(await server.flush(), null);
    } finally {
      await server?.close();
      await authority.close();
      await rm(directory, { recursive: true, force: true });
    }
    await assert.rejects(stat(authority.fixture.privateKeyFile), { code: 'ENOENT' });
  },
);

test(
  'REST verification exercises all three real profiles with the dispatcher import guard active',
  { timeout: 90000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-rest-verified-'));
    try {
      const output = join(directory, 'report');
      await execute(process.execPath, [cli, '--verify', '--output', output], {
        timeout: 80000,
        maxBuffer: 1048576,
      });
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.measured, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.timed, true);
      assert.ok(report.parentResource.elapsedMs > 0);
      assert.equal(report.sampleCount, 0);
      assert.equal(report.profiles.length, 3);
      assert.equal(report.ownedFixtureCleanupComplete, true);
      assert.equal(report.commonLoadRequiresExternalPairing, true);
      assert.deepEqual(
        report.profiles.map((row) => row.mode),
        ['REST_OFF', 'REST_STANDARD', 'REST_DETAILED'],
      );
      for (const row of report.profiles) {
        assert.equal(row.accepted, true);
        assert.equal(
          row.instrumentation.samplingRatio,
          row.mode === 'REST_OFF' ? null : row.mode === 'REST_STANDARD' ? 0.1 : 1,
        );
        assert.equal(row.registry, null);
        assert.equal(row.observationCoverage.dispatcherImported, false);
        assert.equal(row.sampleCount, 0);
        assert.equal(row.measured, false);
        assert.equal(row.timed, false);
        assert.equal(row.classification, 'FUNCTIONAL_PROBE');
        assert.equal(row.warmup.resource, null);
        assert.equal(row.steady.resource, null);
        assert.equal(row.optionality.workloadImportAttempts, 0);
        assert.equal(row.optionality.activeNegativeControls, 2);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        assert.equal(row.usage.requestBytes, null);
        if (row.usage.enabled) {
          assert.equal(row.usage.dispatcherChildren, 0);
          assert.ok(row.usage.httpParents >= 4);
          assert.ok(row.collector.metricBodies > 0);
          assert.ok(row.sdk.metricSeries > 0);
        }
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'REST smoke retains fixed offered samples, actual SDK/parent usage and physically retired workers',
  { timeout: 120000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-rest-paced-'));
    try {
      const output = join(directory, 'report');
      await execute(
        process.execPath,
        [cli, '--smoke', '--output', output, '--rate', '2', '--concurrency', '1'],
        {
          timeout: 110000,
          maxBuffer: 1048576,
          env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
        },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.measured, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.timed, true);
      assert.equal(report.releaseGate, false);
      assert.equal(report.sufficientlyRepeated, false);
      assert.equal(report.sampleCount, 12);
      for (const row of report.profiles) {
        assert.equal(row.warmup.offered, 2);
        assert.equal(row.measured, false);
        assert.equal(row.classification, 'FUNCTIONAL_PROBE');
        assert.equal(row.timed, true);
        assert.equal(row.steady.offered, 4);
        assert.equal(row.steady.completed, 4);
        assert.equal(row.steady.errors, 0);
        assert.equal(row.steady.saturationDrops, 0);
        assert.equal(row.steady.schedulingDrops, 0);
        assert.equal(row.steady.resource.gcDelivery.observerDisconnected, true);
        assert.ok(row.steady.resource.cpuDeltaMicros.user >= 0);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        for (const phase of [row.warmup, row.steady]) {
          const path = join(output, phase.rawArtifact.file),
            bytes = await readFile(path);
          assert.equal((await stat(path)).mode & 0o777, 0o600);
          assert.equal(createHash('sha256').update(bytes).digest('hex'), phase.rawArtifact.sha256);
          const records = bytes.toString('utf8').trim().split('\n').map(JSON.parse);
          assert.equal(
            records.filter((item) => item.recordType === 'sample').length,
            phase.offered,
          );
          assert.equal(records[0].scenarioId, 'tenant-routing-rest-reference-local-dispatch');
          assert.equal(records[0].nodeVersion, process.version);
          assert.equal(records[0].measured, false);
          assert.equal(records[0].classification, 'FUNCTIONAL_PROBE');
          assert.equal(records[0].timed, false);
        }
        if (row.usage.enabled) {
          assert.equal(row.usage.httpParents >= 10, true);
          assert.equal(row.usage.duplicateChildByteCounters, 0);
          assert.ok(row.usage.responseBytes > 0);
          assert.equal(row.sdk.droppedMetrics, 0);
          assert.equal(row.sdk.droppedSpans, 0);
        }
      }
      const names = await readdir(output);
      for (const name of names) assert.equal((await stat(join(output, name))).mode & 0o777, 0o600);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'REST rejects load ambiguity, unsafe output and missing disposable authorization before writes',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-rest-refusal-'));
    try {
      for (const args of [
        ['--measure', '--output', join(directory, 'implicit')],
        ['--verify', '--output', join(directory, 'scenario'), '--scenario', 'capability-discovery'],
        ['--verify', '--output', join(directory, 'rate'), '--rate', '0'],
        ['--verify', '--output', join(directory, 'concurrency'), '--concurrency', '5'],
        ['--smoke', '--output', join(directory, 'authorization')],
      ])
        await assert.rejects(
          execute(process.execPath, [cli, ...args], {
            timeout: 5000,
            maxBuffer: 65536,
            env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '' },
          }),
        );
      assert.deepEqual(await readdir(directory), []);
      const occupied = join(directory, 'occupied');
      await writeFile(occupied, 'retain');
      await assert.rejects(
        execute(process.execPath, [cli, '--verify', '--output', occupied], {
          timeout: 5000,
          maxBuffer: 65536,
        }),
      );
      assert.equal(await readFile(occupied, 'utf8'), 'retain');
      const authority = await startRoutingSustainedFixture();
      try {
        const values = routingSustainedPrivateValues(authority.fixture);
        for (const name of [
          'token',
          'otherToken',
          'emptyToken',
          'foreignToken',
          'invalidToken',
          'unscopedToken',
          'expandedToken',
          'otherExpandedToken',
        ])
          assert.ok(values.includes(authority.fixture[name]));
      } finally {
        await authority.close();
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

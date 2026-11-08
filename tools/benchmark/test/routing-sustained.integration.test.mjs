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
import { startRoutingSustainedFixture } from '../routing-sustained-fixture.mjs';
import {
  createRoutingSustainedServer,
  verifyRoutingSustained,
  routingSustainedCycle,
} from '../routing-sustained-workload.mjs';

test(
  'Routing verification keeps all real profiles unmeasured with no traffic-window resources',
  { timeout: 60000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-verified-'));
    try {
      const output = join(directory, 'report');
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../routing-sustained.mjs', import.meta.url)),
          '--verify',
          '--output',
          output,
          '--scenario',
          'capability-discovery',
        ],
        { timeout: 55000, maxBuffer: 1048576 },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.measured, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.timed, true);
      assert.ok(report.parentResource.elapsedMs > 0);
      assert.equal(report.sampleCount, 0);
      assert.equal(report.profiles.length, 4);
      assert.equal(report.ownedFixtureCleanupComplete, true);
      for (const row of report.profiles) {
        assert.equal(row.verification.actualHttpsRequests, 19);
        assert.equal(row.sampleCount, 0);
        assert.equal(row.measured, false);
        assert.equal(row.timed, false);
        assert.equal(row.classification, 'FUNCTIONAL_PROBE');
        assert.equal(row.warmup.offered, 0);
        assert.equal(row.steady.offered, 0);
        assert.equal(row.warmup.resource, null);
        assert.equal(row.steady.resource, null);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        if (row.usage.enabled) assert.equal(row.usage.actualChildren, 5);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'Native and public routing use actual signed tenants and HTTPS denials before handler effects',
  { timeout: 30000 },
  async () => {
    const authority = await startRoutingSustainedFixture(),
      directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-public-'));
    let server;
    try {
      for (const mode of ['BASELINE', 'FRAMEWORK']) {
        server = await createRoutingSustainedServer(authority.fixture, mode, directory);
        const checked = await verifyRoutingSustained(server, authority.fixture);
        assert.equal(checked.deniedBeforeHandler, 7);
        assert.equal(checked.wrongHostnameRejected, true);
        assert.equal(checked.untrustedCertificateRejected, true);
        for (const scenario of ['local-dispatch', 'capability-discovery', 'authorized-status'])
          for (const tenant of [0, 1])
            await routingSustainedCycle(server, authority.fixture, scenario, tenant);
        assert.deepEqual(server.stats(), { north: 4, south: 2, status: 3, denied: 0 });
        await server.close();
        server = undefined;
      }
    } finally {
      await server?.close();
      await authority.close();
      await rm(directory, { recursive: true, force: true });
    }
    await assert.rejects(stat(authority.fixture.privateKeyFile), { code: 'ENOENT' });
  },
);

test(
  'Routing fixed-duration smoke retains real samples, actual SDK and HTTP-parented child usage',
  { timeout: 150000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-paced-'));
    const output = join(directory, 'report');
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../routing-sustained.mjs', import.meta.url)),
          '--smoke',
          '--output',
          output,
          '--scenario',
          'local-dispatch',
          '--rate',
          '2',
          '--concurrency',
          '1',
        ],
        {
          timeout: 140000,
          maxBuffer: 1048576,
          env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
        },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.releaseGate, false);
      assert.equal(report.measured, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.timed, true);
      assert.equal(report.sufficientlyRepeated, false);
      assert.equal(report.ownedFixtureCleanupComplete, true);
      assert.equal(report.profiles.length, 4);
      assert.equal(report.sampleCount, 16);
      assert.doesNotMatch(
        encoded,
        /owned-routing-(?:north|south)-row|unapproved-client-selection|Bearer |private-north-implementation/,
      );
      for (const row of report.profiles) {
        assert.equal(row.accepted, true);
        assert.equal(row.registry.bindingCount, 6);
        assert.equal(row.registry.operationCount, 3);
        assert.equal(row.registry.tenantCount, 2);
        assert.equal(row.warmup.completed, 2);
        assert.equal(row.measured, false);
        assert.equal(row.classification, 'FUNCTIONAL_PROBE');
        assert.equal(row.timed, true);
        assert.equal(row.steady.offered, 4);
        assert.equal(row.steady.completed, 4);
        for (const phase of [row.warmup, row.steady]) {
          for (const key of ['errors', 'schedulingDrops', 'saturationDrops', 'pending'])
            assert.equal(phase[key], 0);
          assert.equal(phase.measured, false);
          assert.equal(phase.timed, true);
          assert.equal(phase.classification, 'FUNCTIONAL_PROBE');
          assert.equal(phase.resource.gcDelivery.observerDisconnected, true);
          assert.ok(phase.resource.memoryBytes.peakRss > 0);
          const raw = (await readFile(join(output, phase.rawArtifact.file), 'utf8'))
            .trim()
            .split('\n')
            .map((line) => JSON.parse(line));
          const samples = raw.filter((record) => record.recordType === 'sample');
          assert.equal(samples.length, phase.completed);
          assert.ok(samples.every((sample) => sample.status === 'ok' && sample.elapsedMs >= 0));
          assert.equal((await stat(join(output, phase.rawArtifact.file))).mode & 0o777, 0o600);
          assert.equal(raw[0].scenarioId, report.scenarioId);
          assert.equal(raw[0].mode, row.mode);
          assert.ok(raw[0].startedAt && raw[0].gitSha && raw[0].environmentVersions.fastify);
        }
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        if (['STANDARD', 'DETAILED'].includes(row.mode)) {
          assert.ok(row.collector.metricBodies > 0);
          assert.equal(row.usage.actualChildren, 11);
          assert.ok(row.usage.httpParents >= 11);
          assert.equal(row.usage.duplicateChildByteCounters, 0);
          assert.equal(row.usage.quality.dropped, 0);
          assert.equal(row.sdk.exportFailures, 0);
        } else assert.equal(row.usage.enabled, false);
      }
    } catch (error) {
      for (const name of ['baseline', 'framework', 'standard', 'detailed']) {
        const row = await readFile(join(output, name + '-observations.json'), 'utf8')
          .then(JSON.parse)
          .catch(() => null);
        if (row)
          t.diagnostic(
            JSON.stringify({
              mode: row.mode,
              accepted: row.accepted,
              failureStage: row.failureStage,
              failureCode: row.failureCode,
              cleanupComplete: row.cleanupComplete,
              warmup: row.warmup && {
                offered: row.warmup.offered,
                completed: row.warmup.completed,
                errors: row.warmup.errors,
                schedulingDrops: row.warmup.schedulingDrops,
                saturationDrops: row.warmup.saturationDrops,
              },
              steady: row.steady && {
                offered: row.steady.offered,
                completed: row.steady.completed,
                errors: row.steady.errors,
                schedulingDrops: row.steady.schedulingDrops,
                saturationDrops: row.steady.saturationDrops,
              },
            }),
          );
      }
      throw error;
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test('Routing measured mode refuses missing authorization before writing output or issuing credentials', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-refused-'));
  try {
    await assert.rejects(
      promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../routing-sustained.mjs', import.meta.url)),
          '--measure',
          '--output',
          join(directory, 'report'),
          '--scenario',
          'local-dispatch',
          '--rate',
          '2',
          '--concurrency',
          '1',
        ],
        {
          timeout: 10000,
          maxBuffer: 1048576,
          env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '' },
        },
      ),
    );
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Routing CLI refuses existing evidence and relative destinations without replacing files', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-output-'));
  try {
    const sentinel = join(directory, 'sentinel');
    await writeFile(sentinel, 'owned existing evidence');
    const command = fileURLToPath(new URL('../routing-sustained.mjs', import.meta.url));
    for (const output of [directory, './unapproved-output'])
      await assert.rejects(
        promisify(execFile)(
          process.execPath,
          [command, '--verify', '--output', output, '--scenario', 'local-dispatch'],
          { cwd: directory, timeout: 10000, maxBuffer: 1048576 },
        ),
      );
    assert.equal(await readFile(sentinel, 'utf8'), 'owned existing evidence');
    assert.deepEqual(await readdir(directory), ['sentinel']);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

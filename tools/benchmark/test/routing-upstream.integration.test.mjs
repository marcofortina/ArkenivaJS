// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createServer } from 'node:http';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { runRoutingUpstreamWorker } from '../routing-upstream-worker.mjs';
import { startRoutingUpstreamAuthority } from '../routing-upstream-fixture.mjs';

const run = promisify(execFile),
  cli = fileURLToPath(new URL('../routing-upstream.mjs', import.meta.url));

for (const kind of ['verify', 'smoke'])
  test(
    'Fixed approved HTTPS ' +
      kind +
      ' checks five real profiles and private source-bound raw evidence',
    { timeout: 60000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-upstream-test-')),
        output = join(directory, 'report');
      try {
        await run(process.execPath, [cli, '--' + kind, '--output', output], {
          timeout: 55000,
          maxBuffer: 1048576,
          env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
        });
        const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
        assert.equal(report.accepted, true);
        assert.equal(report.releaseGate, false);
        assert.equal(report.measured, false);
        assert.equal(report.timed, kind === 'smoke');
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        for (const field of [
          'percentiles',
          'throughput',
          'errorRate',
          'cpuDelta',
          'rssStatistics',
          'queueDropCount',
          'measurementCoverage',
          'environmentVersions',
        ])
          assert.ok(Object.hasOwn(report, field));
        assert.equal(report.profiles.length, 5);
        assert.equal(report.ownedFixtureCleanupComplete, true);
        assert.equal(report.sampleCount, kind === 'smoke' ? 20 : 0);
        for (const row of report.profiles) {
          const result = row.result;
          assert.equal(row.status, 'UNVERIFIED');
          assert.equal(row.measured, false);
          assert.equal(row.timed, kind === 'smoke');
          assert.equal(row.cpuDelta === null, kind === 'verify');
          assert.equal(row.percentiles === null, kind === 'verify');
          assert.equal(result.cleanupComplete, true);
          assert.equal(result.verification.deniedBeforeUpstream, 8);
          for (const key of [
            'redirectAttempts',
            'oversizedResponseRejected',
            'deadlineExpired',
            'cancelledClients',
            'healthyRecovery',
          ])
            assert.equal(result.verification[key], 1);
          assert.equal(result.finalUpstream.calls, kind === 'smoke' ? 13 : 7);
          assert.equal(result.finalUpstream.activeSockets, 0);
          assert.equal(result.finalUpstream.active, 0);
          assert.equal(result.finalUpstream.requestBytes, 0);
          assert.equal(result.finalUpstream.failures, 0);
          assert.deepEqual(result.finalUpstream.rows, kind === 'smoke' ? [9, 4] : [6, 1]);
          assert.equal(result.unsupported.connectionPoolQueuePressure, null);
          assert.equal(row.processTreeResource.allChildrenWaited, true);
          assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
          for (const phase of [result.warmup, result.steady]) {
            assert.equal(phase.result.errors, 0);
            assert.equal(phase.result.saturationDrops, 0);
            assert.equal(phase.result.schedulingDrops, 0);
            assert.equal(phase.resource === null, kind === 'verify');
            const raw = (
              await readFile(join(output, row.mode.toLowerCase(), phase.rawArtifact.file), 'utf8')
            )
              .trim()
              .split('\n')
              .map(JSON.parse);
            assert.equal(raw[0].scenarioId, report.scenarioId);
            assert.equal(raw[0].nodeVersion, process.version);
            assert.equal(raw[0].measured, false);
            assert.equal(raw[0].classification, 'FUNCTIONAL_PROBE');
            for (const field of [
              'percentiles',
              'throughput',
              'errorRate',
              'cpuDelta',
              'rssStatistics',
              'queueDropCount',
              'measurementCoverage',
              'environmentVersions',
            ])
              assert.ok(Object.hasOwn(raw[0], field));
            assert.deepEqual(raw[0].sourceFilesSha256, report.sourceFilesSha256);
            const samples = raw.filter((record) => record.recordType === 'sample');
            assert.equal(samples.length, phase.result.completed);
            assert.ok(
              samples.every(
                (sample) => sample.status === 'ok' && Number.isFinite(sample.elapsedMs),
              ),
            );
          }
          if (['STANDARD', 'DETAILED'].includes(row.mode)) {
            assert.ok(row.collector.metricBodies > 0);
            assert.equal(result.sdk.sdk.exportFailures, 0);
            assert.equal(result.usage.successfulChildren, kind === 'smoke' ? 9 : 3);
            assert.equal(result.usage.duplicateDownstreamChildByteCounters, 0);
            assert.equal(result.usage.httpParents, result.usage.routingChildren);
          } else {
            assert.equal(result.sdk, null);
            assert.equal(row.collector.bytes, 0);
          }
          assert.equal(
            (await stat(join(output, row.mode.toLowerCase(), 'worker-result.json'))).mode & 0o777,
            0o600,
          );
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

test(
  'An actual SDK collector rejection retains completed raw samples, phase resources and physical cleanup',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-upstream-rejected-')),
      authority = await startRoutingUpstreamAuthority();
    const collector = createServer((request, response) => {
      request.resume();
      request.once('end', () => response.writeHead(500).end('{}'));
    });
    let received = 0;
    collector.on('request', () => received++);
    await new Promise((done) => collector.listen(0, '127.0.0.1', done));
    try {
      const result = await runRoutingUpstreamWorker({
        mode: 'STANDARD',
        output: directory,
        fixture: {
          ...authority.fixture,
          collectorEndpoint: 'http://127.0.0.1:' + collector.address().port,
        },
        metadata: {
          nodeVersion: process.version,
          scenarioId: 'tenant-routing-fixed-approved-https-upstream',
          gitSha: 'test-fixture',
          sourceFilesSha256: {},
          hardware: { qualification: 'test-only' },
        },
        plan: { kind: 'smoke', rate: 2, concurrency: 1, warmupSeconds: 1, measuredSeconds: 2 },
      });
      assert.equal(result.accepted, false);
      assert.equal(result.failure.stage, 'export');
      assert.ok(received > 0);
      assert.equal(result.cleanupComplete, true);
      assert.equal(result.steady.result.completed, 4);
      assert.ok(result.steady.resource);
      assert.equal(result.finalUpstream.activeSockets, 0);
      assert.equal(result.finalUpstream.active, 0);
      const names = await readdir(directory);
      for (const name of ['warmup-checkpoint.json', 'steady-checkpoint.json', 'worker-result.json'])
        assert.ok(names.includes(name));
      const rows = (await readFile(join(directory, 'steady.jsonl'), 'utf8'))
        .trim()
        .split('\n')
        .map(JSON.parse);
      assert.equal(rows.filter((row) => row.recordType === 'sample').length, 4);
      assert.equal(
        JSON.parse(await readFile(join(directory, 'worker-result.json'), 'utf8')).accepted,
        false,
      );
    } finally {
      collector.closeAllConnections();
      await new Promise((done) => collector.close(done));
      await authority.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);

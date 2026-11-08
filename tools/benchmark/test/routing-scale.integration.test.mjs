// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startRoutingSustainedFixture } from '../routing-sustained-fixture.mjs';
import {
  createRoutingScaleServer,
  verifyRoutingScale,
  routingScaleCycle,
} from '../routing-scale-workload.mjs';

for (const size of [1, 100, 10000])
  test(
    'Exact ' +
      size +
      '-binding native/public HTTPS dispatch retains signed authority and complete isolated capabilities',
    { timeout: 90000 },
    async () => {
      const authority = await startRoutingSustainedFixture(),
        output = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-scale-'));
      let server;
      try {
        for (const mode of ['BASELINE', 'FRAMEWORK']) {
          server = await createRoutingScaleServer(authority.fixture, mode, output, size);
          assert.equal(server.registry.bindings.length, size);
          assert.equal(new Set(server.registry.bindings.map((row) => row.tenantId)).size, size);
          const checked = await verifyRoutingScale(server, authority.fixture);
          assert.equal(checked.actualHttpsRequests, 15);
          assert.equal(checked.boundActorsExercised, size === 1 ? 1 : 2);
          assert.equal(checked.capabilitiesCompleteAndIsolated, true);
          await routingScaleCycle(server, authority.fixture, 0);
          await routingScaleCycle(server, authority.fixture, 1);
          assert.deepEqual(server.stats(), {
            north: size === 1 ? 5 : 4,
            south: size === 1 ? 0 : 2,
            status: 0,
            denied: 0,
            intermediate: 0,
          });
          assert.equal(server.providerLoadCount(), mode === 'BASELINE' ? 0 : 1);
          assert.equal(server.nativeMapBuildCount, mode === 'BASELINE' ? 1 : null);
          await server.close();
          server = undefined;
        }
      } finally {
        await server?.close();
        await authority.close();
        await rm(output, { recursive: true, force: true });
      }
      await assert.rejects(stat(authority.fixture.privateKeyFile), { code: 'ENOENT' });
    },
  );

test(
  'Scale CLI smoke keeps exact one/10000 catalogs, real SDK/parented usage and raw owned samples',
  { timeout: 150000 },
  async () => {
    const { execFile } = await import('node:child_process'),
      { promisify } = await import('node:util'),
      { fileURLToPath } = await import('node:url'),
      { readFile, readdir } = await import('node:fs/promises'),
      { createHash } = await import('node:crypto');
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-scale-cli-'));
    try {
      let previousRegistryBytes = 0;
      for (const size of [1, 10000]) {
        const output = join(directory, 'size-' + size);
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../routing-scale.mjs', import.meta.url)),
            '--smoke',
            '--output',
            output,
            '--bindings',
            String(size),
            '--rate',
            '2',
            '--concurrency',
            '1',
          ],
          {
            timeout: 65000,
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
        assert.equal(report.registryBindings, size);
        assert.equal(report.sampleCount, 16);
        assert.equal(report.unsupported.memoryPer1000Bindings, null);
        assert.equal(report.unsupported.coldStartVariance, null);
        assert.doesNotMatch(
          encoded,
          /owned-routing-(?:north|south)-row|private-scale-implementation|Bearer /,
        );
        assert.equal(report.profiles.length, 4);
        const registryBytes = report.profiles[0].registry.jsonBytes;
        assert.ok(registryBytes > previousRegistryBytes);
        previousRegistryBytes = registryBytes;
        for (const row of report.profiles) {
          assert.equal(row.accepted, true);
          assert.equal(row.measured, false);
          assert.equal(row.classification, 'FUNCTIONAL_PROBE');
          assert.equal(row.timed, true);
          assert.equal(row.registry.jsonBytes, registryBytes);
          assert.equal(row.registry.bindingCount, size);
          assert.equal(row.registry.tenantCount, size);
          assert.equal(row.registry.operationCount, 1);
          assert.equal(row.registry.implementationCount, 1);
          assert.equal(row.registry.providerLoadCountAtStartup, row.mode === 'BASELINE' ? 0 : 1);
          assert.equal(row.registry.providerLoadCountAfterTraffic, row.mode === 'BASELINE' ? 0 : 1);
          assert.equal(row.registry.nativeMapBuildCount, row.mode === 'BASELINE' ? 1 : null);
          assert.equal(row.verification.boundActorsExercised, size === 1 ? 1 : 2);
          assert.equal(row.steady.sourceCounters.after.intermediate, 0);
          if (size === 1) assert.equal(row.steady.sourceCounters.after.south, 0);
          assert.equal(row.steady.completed, 4);
          assert.equal(row.steady.errors, 0);
          assert.equal(row.steady.saturationDrops, 0);
          assert.equal(row.steady.schedulingDrops, 0);
          assert.equal(row.steady.resource.gcDelivery.observerDisconnected, true);
          assert.equal(row.processTreeResource.allChildrenWaited, true);
          assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
          if (row.usage.enabled) {
            assert.equal(row.usage.actualChildren, size === 1 ? 9 : 10);
            assert.ok(row.usage.httpParents >= row.usage.actualChildren);
            assert.equal(row.usage.duplicateChildByteCounters, 0);
            assert.equal(row.sdk.droppedMetrics, 0);
            assert.equal(row.sdk.exportFailures, 0);
            assert.ok(row.collector.metricBodies > 0);
            const exports = (await readFile(join(output, row.collector.rawArtifact.file), 'utf8'))
              .trim()
              .split('\n')
              .map(JSON.parse);
            for (const item of exports)
              if (item.path === '/v1/metrics')
                assert.doesNotMatch(
                  JSON.stringify(item.body),
                  /scale-tenant-[0-9]+|private-scale-implementation/,
                );
            if (row.mode === 'DETAILED') {
              const traces = exports.filter((item) => item.path === '/v1/traces');
              assert.ok(traces.length > 0);
              assert.match(JSON.stringify(traces), /routing\.implementation/);
              assert.match(JSON.stringify(traces), /private-scale-implementation/);
            }
          }
          for (const phase of [row.warmup, row.steady]) {
            const file = join(output, phase.rawArtifact.file),
              bytes = await readFile(file);
            assert.equal(
              createHash('sha256').update(bytes).digest('hex'),
              phase.rawArtifact.sha256,
            );
            const records = bytes.toString('utf8').trim().split('\n').map(JSON.parse);
            assert.equal(records[0].registryBindings, size);
            assert.equal(records[0].measured, false);
            assert.equal(records[0].classification, 'FUNCTIONAL_PROBE');
            assert.equal(records[0].timed, false);
            assert.equal(phase.measured, false);
            assert.equal(phase.timed, true);
            assert.equal(
              records.filter((entry) => entry.recordType === 'sample').length,
              phase.offered,
            );
          }
        }
        for (const name of await readdir(output))
          assert.equal((await stat(join(output, name))).mode & 0o777, 0o600);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'Scale CLI rejects unbounded size and missing common load or authorization before evidence writes',
  { timeout: 30000 },
  async () => {
    const { execFile } = await import('node:child_process'),
      { promisify } = await import('node:util'),
      { fileURLToPath } = await import('node:url'),
      { readdir } = await import('node:fs/promises');
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-scale-refused-'));
    try {
      const cli = fileURLToPath(new URL('../routing-scale.mjs', import.meta.url));
      for (const args of [
        ['--verify', '--bindings', '10001'],
        ['--verify'],
        ['--measure', '--bindings', '1'],
        ['--smoke', '--bindings', '100'],
        ['--verify', '--bindings', '100', '--scenario', 'capability-discovery'],
      ])
        await assert.rejects(
          promisify(execFile)(
            process.execPath,
            [cli, ...args, '--output', join(directory, 'forbidden')],
            {
              timeout: 5000,
              maxBuffer: 65536,
              env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '' },
            },
          ),
        );
      assert.deepEqual(await readdir(directory), []);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'Scale verify distinguishes actual parent timing from absent traffic windows in all four profiles',
  { timeout: 60000 },
  async () => {
    const { execFile } = await import('node:child_process'),
      { promisify } = await import('node:util'),
      { fileURLToPath } = await import('node:url'),
      { readFile } = await import('node:fs/promises');
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-scale-qualification-'));
    try {
      const output = join(directory, 'verify');
      const observed = await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../routing-scale.mjs', import.meta.url)),
          '--verify',
          '--output',
          output,
          '--bindings',
          '1',
        ],
        { timeout: 55000, maxBuffer: 65536 },
      );
      const summary = JSON.parse(observed.stdout);
      assert.equal(summary.measured, false);
      assert.equal(summary.classification, 'FUNCTIONAL_PROBE');
      assert.equal(summary.timed, true);
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.measured, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.timed, true);
      assert.equal(report.releaseGate, false);
      assert.ok(report.parentResource.elapsedMs > 0);
      assert.equal(report.sampleCount, 0);
      assert.equal(report.profiles.length, 4);
      for (const row of report.profiles) {
        assert.equal(row.accepted, true);
        assert.equal(row.measured, false);
        assert.equal(row.timed, false);
        for (const phase of [row.warmup, row.steady]) {
          assert.equal(phase.measured, false);
          assert.equal(phase.timed, false);
          assert.equal(phase.completed, 0);
          assert.equal(phase.resource, null);
        }
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, rm, readFile, stat, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startupMemoryFields, summarizeStartupMemory } from '../routing-startup-memory.mjs';

const execute = promisify(execFile),
  cli = fileURLToPath(new URL('../routing-startup.mjs', import.meta.url));

test(
  'Fresh startup children separate real readiness/authorization and reject invalid snapshots before any listener',
  { timeout: 150000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-startup-')),
      output = process.env.ARKENIVA_ROUTING_STARTUP_TEST_DIRECTORY ?? join(directory, 'report');
    try {
      await execute(process.execPath, [cli, '--verify', '--output', output], {
        timeout: 140000,
        maxBuffer: 1048576,
        env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
      });
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.observations.length, 9);
      assert.equal(report.validStartupCases, 6);
      assert.equal(report.invalidRejectedBeforeListenCases, 3);
      assert.equal(report.sampleCount, 9);
      assert.equal(report.authorizedResponseSampleCount, 6);
      assert.equal(report.sufficientlyRepeated, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.ownedFixtureCleanupComplete, true);
      assert.equal(new Set(report.observations.map((row) => row.workerPid)).size, 9);
      assert.deepEqual(
        report.observedActivationMemory,
        summarizeStartupMemory(report.observations),
      );
      assert.equal(report.observedActivationMemory.comparisons.length, 4);
      assert.doesNotMatch(
        encoded,
        /owned-routing-(?:north|south)-row|Bearer |unapproved-client-selection/,
      );
      for (const row of report.observations) {
        assert.equal(row.accepted, true);
        assert.equal(row.classification, 'FUNCTIONAL_PROBE');
        assert.equal(row.measured, false);
        assert.equal(row.timed, true);
        assert.equal(row.cleanupComplete, true);
        assert.equal(row.stateAfterCleanup, 'CLOSED');
        assert.equal(row.logPrivacyViolations, 0);
        assert.equal(row.resource.gcDelivery.observerDisconnected, true);
        assert.equal(row.nodeListenerObservation.remainingListeningServers, 0);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        assert.equal(row.unsupported.osPageCacheCold, null);
        const compiler = row.routerCompilationObservation;
        assert.ok(compiler);
        assert.equal(compiler.library, 'find-my-way');
        assert.equal(compiler.version, '9.10.0');
        assert.equal(compiler.attempted, compiler.compiled + compiler.rejected);
        assert.equal(row.dataset.measuredCompiledRouteCount, compiler.compiled);
        assert.ok(row.routerCompilationAfterCleanup.attempted >= compiler.attempted);
        assert.equal(row.compilerObserverRestored, true);
        assert.equal(row.providerLoads, row.mode === 'BASELINE' ? 0 : 1);
        assert.equal(
          row.dataset.bindingCount,
          row.scenario.snapshot === 'duplicate-binding' ? 101 : row.scenario.bindings,
        );
        assert.equal(row.dataset.uniqueBindingCount, row.scenario.bindings);
        for (const phase of ['beforeDataset', 'afterDataset', 'afterConfiguration', 'afterCleanup'])
          for (const field of startupMemoryFields)
            assert.ok(
              Number.isSafeInteger(row.memoryEndpoints[phase][field]) &&
                row.memoryEndpoints[phase][field] >= 0,
            );
        for (const field of [
          'applicationImportsMs',
          'datasetConstructionMs',
          'applicationConfigurationMs',
          'workerModuleEntryElapsedMs',
          'workerRunThroughCleanupMs',
        ])
          assert.ok(Number.isFinite(row.timings[field]) && row.timings[field] >= 0);
        assert.ok(row.supervisorCallThroughRetirementMs >= row.timings.workerRunThroughCleanupMs);
        if (row.scenario.snapshot === 'valid') {
          assert.equal(row.sampleCount, 1);
          assert.equal(row.authorizedResponseSampleCount, 1);
          assert.equal(row.nodeListenerObservation.listenAttempts, 1);
          assert.equal(row.nodeListenerObservation.listeningEvents, 1);
          assert.equal(row.nodeListenerObservation.closeEvents, 1);
          assert.equal(row.firstResponse.actualAuthorizedHandlerCalls, 1);
          assert.equal(row.handlerCounters.north, 1);
          assert.ok(row.timings.startToReadyMs >= 0);
          assert.ok(row.timings.firstAuthorizedResponseMs >= 0);
          assert.ok(row.timings.startToFirstAuthorizedResponseMs >= row.timings.startToReadyMs);
          assert.equal(row.timings.startToRejectedMs, null);
          assert.equal(row.expectedFailureObserved, false);
          assert.ok(compiler.compiled > 0);
          assert.equal(compiler.rejected, 0);
          for (const phase of ['afterReady', 'afterFirstResponse'])
            for (const field of startupMemoryFields)
              assert.ok(
                Number.isSafeInteger(row.memoryEndpoints[phase][field]) &&
                  row.memoryEndpoints[phase][field] >= 0,
              );
        } else {
          assert.equal(row.sampleCount, 1);
          assert.equal(row.authorizedResponseSampleCount, 0);
          assert.equal(row.expectedFailureObserved, true);
          assert.equal(row.memoryEndpoints.afterReady, null);
          assert.equal(row.memoryEndpoints.afterFirstResponse, null);
          assert.equal(row.firstResponse, null);
          assert.equal(row.nodeListenerObservation.listenAttempts, 0);
          assert.equal(row.nodeListenerObservation.listeningEvents, 0);
          assert.equal(row.stateBeforeCleanup, 'CLOSED');
          assert.equal(row.timings.startToReadyMs, null);
          assert.ok(row.timings.startToRejectedMs >= 0);
          assert.equal(row.timings.firstAuthorizedResponseMs, null);
          assert.deepEqual(row.handlerCounters, {
            north: 0,
            south: 0,
            status: 0,
            denied: 0,
            intermediate: 0,
          });
          assert.ok(row.errorCodes.includes('EK_TROUTE_REGISTRY'));
        }
      }
      for (const mode of ['BASELINE', 'FRAMEWORK']) {
        const valid = report.observations.filter(
          (row) => row.mode === mode && row.scenario.snapshot === 'valid',
        );
        assert.equal(valid.length, 3);
        assert.equal(new Set(valid.map((row) => row.dataset.measuredCompiledRouteCount)).size, 1);
      }
      for (const name of await readdir(output))
        assert.equal((await stat(join(output, name))).mode & 0o777, 0o600);
    } catch (error) {
      for (const name of await readdir(output).catch(() => []))
        if (name.endsWith('-observations.json')) {
          const row = JSON.parse(await readFile(join(output, name), 'utf8'));
          t.diagnostic(
            JSON.stringify({
              scenario: row.scenario,
              accepted: row.accepted,
              failedStage: row.failedStage,
              codes: row.errorCodes,
              cleanupComplete: row.cleanupComplete,
              listeners: row.nodeListenerObservation,
            }),
          );
        }
      throw error;
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'Startup refuses missing disposable authorization, unsafe paths and existing evidence without changes',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-startup-refused-'));
    try {
      for (const [args, authorized] of [
        [['--verify', '--output', join(directory, 'no-authority')], false],
        [['--verify', '--output', 'relative'], true],
        [['--verify', '--output', join(directory, 'extra'), '--bindings', '100'], true],
        [
          [
            '--verify',
            '--output',
            fileURLToPath(new URL('../../forbidden-startup-output', import.meta.url)),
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
        execute(process.execPath, [cli, '--verify', '--output', existing], {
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

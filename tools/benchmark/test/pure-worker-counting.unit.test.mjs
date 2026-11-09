// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { test } from 'node:test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { runPureComparison } from '../pure-comparison.mjs';

test(
  'Synchronous benchmark callbacks execute exactly warmup plus measured iterations',
  { timeout: 10000 },
  async () => {
    for (const measure of [false, true]) {
      const worker = fork(new URL('./fixtures/counted-sync-worker.mjs', import.meta.url), [], {
        execArgv: [],
        serialization: 'advanced',
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
        env: { LANG: 'C.UTF-8', TZ: 'UTC', NODE_ENV: 'test' },
      });
      let message;
      const completed = new Promise((resolve, reject) => {
        worker.once('error', reject);
        worker.on('message', (value) => {
          assert.equal(message, undefined);
          message = value;
        });
        worker.once('close', (code, signal) => {
          try {
            assert.equal(code, 0);
            assert.equal(signal, null);
            resolve();
          } catch (error) {
            reject(error);
          }
        });
      });
      const timeout = setTimeout(() => worker.kill('SIGKILL'), 8000);
      try {
        worker.send({ mode: 'BASELINE', fixture: {}, measure });
        await completed;
        assert.equal(message.ok, true);
        const result = message.result;
        assert.equal(result.verification.callsBeforeWorkload, 0);
        assert.equal(result.completion.actualCalls, measure ? 120 : 0);
        assert.equal(result.records.length, measure ? 1 : 0);
        if (measure) {
          assert.equal(result.records[0].sampleCount, 100);
          assert.equal(result.records[0].warmupIterations, 20);
          assertRawLatencySamples(result.records[0]);
          assert.equal(result.resource.gcDelivery.observerDisconnected, true);
          assert.equal(result.resource.gcDelivery.drainedEventLoopTurns, 2);
          assert.match(
            result.resourceSourceFilesSha256['tools/benchmark/gc-observer.mjs'],
            /^[a-f0-9]{64}$/,
          );
        } else {
          assert.equal(result.resource, null);
          assert.equal(Object.hasOwn(result, 'resourceSourceFilesSha256'), false);
        }
      } finally {
        clearTimeout(timeout);
        if (worker.exitCode === null && worker.signalCode === null) {
          worker.kill('SIGKILL');
          await completed;
        }
      }
    }
  },
);

test(
  'Actual shared comparisons bind GC sources only for measured workers and retain exact callback counts',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-pure-provenance-'));
    try {
      for (const operation of ['--verify', '--smoke']) {
        const report = await runPureComparison(
          {
            scenarioId: 'counted-source-provenance-correctness',
            fixture: {},
            worker: new URL('./fixtures/counted-sync-worker.mjs', import.meta.url),
            privacyValues: ['owned-private-provenance-control'],
            privacyField: 'inputOccurrences',
            inputs: { correctnessOnly: true },
            observationCoverage: 'Actual shared worker callback and source-binding control',
            limitations:
              'Synthetic correctness fixture; no framework performance or release acceptance claim',
          },
          [operation, join(directory, operation.slice(2))],
        );
        const measured = operation === '--smoke',
          expectedNames = [
            'pure-comparison.mjs',
            'pure-collector.mjs',
            ...(measured
              ? [
                  'pure-worker.mjs',
                  'gc-observer.mjs',
                  'http-analysis.mjs',
                  'pure-worker-failure.mjs',
                ]
              : []),
          ];
        assert.deepEqual(
          Object.keys(report.sourceFilesSha256).sort(),
          expectedNames.map((name) => 'tools/benchmark/' + name).sort(),
        );
        for (const name of expectedNames)
          assert.equal(
            report.sourceFilesSha256['tools/benchmark/' + name],
            createHash('sha256')
              .update(await readFile(new URL('../' + name, import.meta.url)))
              .digest('hex'),
          );
        assert.equal(report.records.length, 4);
        for (const row of report.records) {
          assert.equal(row.completion.actualCalls, measured ? 120 : 0);
          if (measured) {
            assert.equal(row.resource.gcDelivery.observerDisconnected, true);
            assert.equal(row.records[0].sampleCount, 100);
            assert.equal(row.records[0].warmupIterations, 20);
          } else {
            assert.equal(row.resource, null);
            assert.equal(Object.hasOwn(row, 'resourceSourceFilesSha256'), false);
          }
        }
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { test } from 'node:test';

test(
  'Actual pure worker freezes resources before GC delivery and excludes real outside CPU, resident memory and collection',
  { timeout: 15000 },
  async () => {
    for (const measure of [false, true]) {
      const child = fork(new URL('./fixtures/pure-worker-gc-child.mjs', import.meta.url), [], {
        execArgv: ['--expose-gc', '--max-old-space-size=256'],
        serialization: 'advanced',
        stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
        env: { LANG: 'C.UTF-8', TZ: 'UTC', NODE_ENV: 'test' },
      });
      let message,
        outputBytes = 0;
      child.stderr.on('data', (data) => {
        outputBytes += data.length;
      });
      const completed = new Promise((resolve, reject) => {
        child.once('error', reject);
        child.on('message', (value) => {
          assert.equal(message, undefined);
          message = value;
        });
        child.once('close', (code, signal) => {
          try {
            assert.equal(code, 0);
            assert.equal(signal, null);
            resolve();
          } catch (error) {
            reject(error);
          }
        });
      });
      const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
      try {
        child.send({ mode: 'BASELINE', fixture: {}, measure });
        await completed;
        assert.equal(outputBytes, 0);
        assert.equal(message.ok, true);
        const { completion, resource } = message.result;
        assert.equal(completion.actualCalls, measure ? 120 : 0);
        if (!measure) {
          assert.equal(resource, null);
          assert.equal(completion.forcedInside, false);
          assert.equal(completion.forcedOutside, false);
          assert.equal(completion.referenceFreezeCount, 0);
          assert.equal(completion.lateGcIsolationVerified, false);
          assert.equal(Object.hasOwn(message.result, 'resourceSourceFilesSha256'), false);
          continue;
        }
        const quality = resource.gcDelivery,
          inside = completion.independentlyObserved.filter(
            (entry) =>
              entry.start >= quality.windowStartMs &&
              entry.start + entry.duration <= quality.windowEndMs,
          ),
          outside = completion.independentlyObserved.filter(
            (entry) => entry.start >= quality.windowEndMs,
          );
        assert.equal(completion.forcedInside, true);
        assert.equal(completion.forcedOutside, true);
        assert.equal(completion.referenceFreezeCount, 1);
        assert.ok(Number.isFinite(completion.independentFrozenAt));
        assert.ok(completion.independentFrozenAt <= completion.completionAt);
        assert.equal(completion.lateGcIsolationVerified, true);
        assert.ok(inside.length >= 1);
        assert.ok(outside.length >= 1);
        assert.equal(resource.gcCount, inside.length);
        assert.equal(
          resource.gcDurationMs,
          inside.reduce((sum, entry) => sum + entry.duration, 0),
        );
        assert.ok(quality.excludedAfterWindow >= outside.length);
        assert.ok(quality.inWindowEntriesDeliveredAfterEnd >= 1);
        assert.equal(quality.observerDisconnected, true);
        assert.equal(quality.drainedEventLoopTurns, 2);
        assert.equal(resource.elapsedMs, quality.windowEndMs - quality.windowStartMs);
        assert.ok(quality.windowEndMs < completion.completionAt);
        assert.deepEqual(resource.cpuDeltaMicros, completion.capturedCpu);
        assert.ok(resource.memoryBytes.peakRss < completion.outsideRss);
        assert.equal(completion.outsideResidentBytes, 128 * 1048576);
        assert.equal(message.result.records[0].sampleCount, 100);
        assert.equal(message.result.records[0].warmupIterations, 20);
        assert.match(
          message.result.resourceSourceFilesSha256['tools/benchmark/gc-observer.mjs'],
          /^[a-f0-9]{64}$/,
        );
      } finally {
        clearTimeout(timer);
        if (child.exitCode === null && child.signalCode === null) {
          child.kill('SIGKILL');
          await completed;
        }
      }
    }
  },
);

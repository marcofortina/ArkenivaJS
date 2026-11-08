// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { socketEchoCounts, socketOfferWindow, measureSocketEcho } from '../socket-sustained.mjs';
import { runPureComparison } from '../pure-comparison.mjs';

function clock(early = false) {
  let now = 0;
  return {
    now: () => now,
    async wait(milliseconds) {
      now += early ? Math.max(0, milliseconds - 0.25) : milliseconds;
      await setImmediate();
    },
  };
}

test('Socket timing plans preserve legacy counts and select bounded fixed windows', () => {
  assert.deepEqual(socketEchoCounts({}), {
    measured: 100,
    warmup: 20,
    total: 120,
    maximumRetained: 128,
  });
  const pilot = socketEchoCounts({ sustainedEcho: { kind: 'pilot', rate: 2 } });
  assert.equal(pilot.warmupSeconds, 60);
  assert.equal(pilot.measuredSeconds, 180);
  assert.equal(pilot.warmup, 120);
  assert.equal(pilot.measured, 360);
  assert.equal(pilot.total, 480);
  assert.equal(pilot.maximumRetained, 488);
  assert.ok(Object.isFrozen(pilot));
  for (const plan of [
    { kind: 'full', rate: 2 },
    { kind: 'pilot', rate: 0 },
    { kind: 'pilot', rate: 9 },
    { kind: 'pilot', rate: 1.5 },
    { kind: 'pilot', rate: 2, seconds: 1 },
  ])
    assert.throws(() => socketEchoCounts({ sustainedEcho: plan }));
});

test('Early wakes preserve complete socket phases without tenant or payload fields', async () => {
  const result = await measureSocketEcho(
    async () => true,
    socketEchoCounts({ sustainedEcho: { kind: 'smoke', rate: 2 } }),
    clock(true),
  );
  assert.equal(result.accepted, true);
  assert.equal(result.loadWindows.warmup.elapsedMs >= 1000, true);
  assert.equal(result.loadWindows.measured.elapsedMs >= 2000, true);
  assert.equal(result.sampleCount, 4);
  assert.equal(result.warmupIterations, 2);
  assert.equal(result.confidenceInterval95, null);
  assert.equal(result.releaseGate, false);
  for (const phase of Object.values(result.loadWindows)) {
    assert.equal(phase.samples.length, phase.offered);
    for (const row of phase.samples)
      assert.deepEqual(Object.keys(row).sort(), ['elapsedMs', 'index', 'lagMs', 'status']);
  }
});

test('A failed warmup retains safe observations and never starts steady work', async () => {
  let calls = 0;
  const result = await measureSocketEcho(
    async () => {
      calls++;
      throw new Error('Private provider diagnostic');
    },
    socketEchoCounts({ sustainedEcho: { kind: 'smoke', rate: 2 } }),
    clock(),
  );
  assert.equal(calls, 2);
  assert.equal(result.accepted, false);
  assert.equal(result.loadWindows.warmup.errors, 2);
  assert.equal(result.loadWindows.measured, null);
  assert.equal(result.sampleCount, 0);
  assert.ok(!JSON.stringify(result).includes('Private provider diagnostic'));
});

test('Busy socket offers remain visible and physical callback completion is awaited', async () => {
  let now = 0,
    release;
  const held = new Promise((done) => {
    release = done;
  });
  const result = await socketOfferWindow(
    () => held,
    { rate: 2, seconds: 1 },
    {
      now: () => now,
      async wait(milliseconds) {
        now += milliseconds;
        if (now >= 1000) release();
        await setImmediate();
      },
    },
  );
  assert.equal(result.completed, 1);
  assert.equal(result.saturationDrops, 1);
  assert.equal(result.pending, 0);
  assert.equal(result.samples.length, 2);
});

test('Late socket slots remain scheduling losses without completion-paced replacement', async () => {
  let now = 0;
  const result = await socketOfferWindow(
    async () => true,
    { rate: 2, seconds: 2 },
    {
      now: () => now,
      async wait(milliseconds) {
        now += milliseconds + 501;
        await setImmediate();
      },
    },
  );
  assert.ok(result.schedulingDrops > 0);
  assert.equal(result.samples.length, 4);
  assert.equal(result.completed + result.schedulingDrops, result.offered);
});

test('Only explicit sustained supervision can select a longer finite profile budget', async () => {
  for (const definition of [
    { resourceProfile: 'sustained', profileTimeoutMs: 280000 },
    { superviseProcessTree: true, profileTimeoutMs: 280000 },
    { superviseProcessTree: true, resourceProfile: 'unknown' },
    { superviseProcessTree: true, resourceProfile: 'sustained', profileTimeoutMs: 300001 },
    Object.defineProperty({ superviseProcessTree: true }, 'resourceProfile', {
      get() {
        throw new Error('Profile getter invoked');
      },
    }),
  ])
    await assert.rejects(
      runPureComparison(definition, ['--smoke', '/private/unused-socket-window']),
    );
});

test('The real socket CLI rejects unmarked sustained windows before allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-window-authority-'));
  try {
    const result = spawnSync(
      process.execPath,
      [
        fileURLToPath(new URL('../socket.mjs', import.meta.url)),
        '--pilot-tcp64',
        join(directory, 'out'),
      ],
      {
        env: { PATH: process.env.PATH, ARKENIVA_SOCKET_BENCHMARK_DISPOSABLE: '1' },
        encoding: 'utf8',
        timeout: 10000,
      },
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /explicit disposable authority/);
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

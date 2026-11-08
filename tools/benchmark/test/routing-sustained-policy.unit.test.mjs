// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, stat, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import {
  routingSustainedPlan,
  routingSustainedOffers,
  assertRoutingNoLoss,
  assertRoutingSample,
  createRoutingPrivateWriter,
} from '../routing-sustained-policy.mjs';
import { assertRoutingPrivacy } from '../routing-sustained-fixture.mjs';
import { assertRoutingHandlerDelta } from '../routing-sustained-workload.mjs';

const argumentsFor = (kind) => [
  kind,
  '--output',
  '/private/new-routing',
  '--scenario',
  'local-dispatch',
];

test('Routing plans retain explicit common60/180 load and reject ambiguous or excessive settings', () => {
  assert.throws(() => routingSustainedPlan(argumentsFor('--measure')));
  const plan = routingSustainedPlan([
    ...argumentsFor('--measure'),
    '--rate',
    '5',
    '--concurrency',
    '2',
  ]);
  assert.deepEqual(
    [plan.rate, plan.concurrency, plan.warmupSeconds, plan.measuredSeconds],
    [5, 2, 60, 180],
  );
  assert.equal(Object.isFrozen(plan), true);
  for (const [name, value] of [
    ['--rate', '0'],
    ['--rate', '51'],
    ['--rate', '1e1'],
    ['--rate', '01'],
    ['--concurrency', '5'],
  ])
    assert.throws(() => routingSustainedPlan([...argumentsFor('--smoke'), name, value]));
  for (const args of [
    argumentsFor('--full'),
    [...argumentsFor('--smoke'), '--rate'],
    [...argumentsFor('--smoke'), '--rate', '1', '--rate', '2'],
    [...argumentsFor('--smoke'), '--unknown', '1'],
  ])
    assert.throws(() => routingSustainedPlan(args));
});

test('Fixed routing offers retain every busy-slot drop without completion-paced substitution', async () => {
  let now = 0,
    release;
  const rows = [],
    held = new Promise((done) => {
      release = done;
    });
  const result = await routingSustainedOffers(
    () => held,
    { rate: 10, seconds: 1, concurrency: 1 },
    { append: (row) => rows.push(row) },
    {
      now: () => now,
      async wait(milliseconds) {
        now += milliseconds;
        if (now >= 1000) release();
        await setImmediate();
      },
    },
  );
  assert.equal(result.offered, 10);
  assert.equal(result.completed, 1);
  assert.equal(result.saturationDrops, 9);
  assert.equal(result.maximumActive, 1);
  assert.equal(result.pending, 0);
  assert.equal(rows.length, 10);
  assert.equal(rows.filter((row) => row.status === 'saturation-drop').length, 9);
  assert.throws(() => assertRoutingNoLoss(result));
});

test('Routing scheduler distinguishes late offers, actual operation errors and tenant alternation', async () => {
  let now = 0,
    first = true;
  const rows = [],
    observed = [];
  const result = await routingSustainedOffers(
    async (index, tenantIndex) => {
      observed.push([index, tenantIndex]);
      if (index === 4) throw new Error('Synthetic operation failure');
    },
    { rate: 10, seconds: 1, concurrency: 2 },
    { append: (row) => rows.push(row) },
    {
      now: () => now,
      async wait(milliseconds) {
        now += milliseconds + (first ? 101 : 0);
        first = false;
        await setImmediate();
      },
    },
  );
  assert.equal(result.offered, 10);
  assert.equal(result.schedulingDrops, 1);
  assert.equal(result.errors, 1);
  assert.equal(result.completed, 8);
  assert.equal(result.pending, 0);
  assert.equal(rows.length, 10);
  assert.ok(observed.every(([index, tenant]) => tenant === index % 2));
  assert.throws(() => assertRoutingNoLoss(result));
});

test('Early timer wakes cannot advance routing offers or shorten the measurement window', async () => {
  let now = 0,
    waits = 0;
  const calls = [];
  const result = await routingSustainedOffers(
    (index) => {
      calls.push({ index, at: now });
    },
    { rate: 10, seconds: 1, concurrency: 1 },
    undefined,
    {
      now: () => now,
      async wait(milliseconds) {
        assert.ok(++waits < 50, 'Deadline waiting must remain bounded for this progressing clock');
        await setImmediate();
        now += Math.max(0, milliseconds - 0.25);
        await setImmediate();
      },
    },
  );
  assertRoutingNoLoss(result);
  assert.equal(calls.length, 10);
  assert.ok(
    calls.every((call) => call.at >= call.index * 100),
    'No callback may precede its fixed offered slot',
  );
  assert.ok(result.elapsedMs >= 1000, 'The complete nominal window must elapse');
});

test('Private routing artifacts are exclusive0600 and refuse capacity, payload fields and private values', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-routing-raw-'));
  try {
    const path = join(directory, 'raw.jsonl'),
      writer = await createRoutingPrivateWriter(path, 128);
    writer.append({ index: 1 });
    assert.throws(() => writer.append({ text: 'x'.repeat(129) }));
    const proof = await writer.close(),
      bytes = await readFile(path);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    assert.equal(proof.bytes, bytes.length);
    assert.equal(proof.sha256, createHash('sha256').update(bytes).digest('hex'));
    await assert.rejects(createRoutingPrivateWriter(path));
    await assert.rejects(writer.close());
    assert.throws(() =>
      assertRoutingSample({
        index: 0,
        tenantIndex: 0,
        elapsedMs: 1,
        lagMs: 0,
        status: 'ok',
        payload: 'private',
      }),
    );
    assert.throws(() =>
      assertRoutingPrivacy({ value: 'owned-private-input' }, ['owned-private-input']),
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Independent routing counters refuse wrong tenant selection, denied effects and invented discovery work', () => {
  const before = { north: 3, south: 1, status: 1, denied: 0 };
  assertRoutingHandlerDelta(
    before,
    { north: 4, south: 2, status: 1, denied: 0 },
    'local-dispatch',
    [1, 1],
  );
  assert.throws(() =>
    assertRoutingHandlerDelta(
      before,
      { north: 5, south: 1, status: 1, denied: 0 },
      'local-dispatch',
      [1, 1],
    ),
  );
  assert.throws(() =>
    assertRoutingHandlerDelta(before, { ...before, denied: 1 }, 'capability-discovery', [1, 1]),
  );
  assert.throws(() =>
    assertRoutingHandlerDelta(before, { ...before, north: 4 }, 'capability-discovery', [1, 1]),
  );
});

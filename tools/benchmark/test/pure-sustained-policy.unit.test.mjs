// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { summarizeSteadyBatches } from '../pure-sustained.mjs';
import {
  pureSustainedPlan,
  pureBatchCsv,
  pureBatchOffers,
  qualifyPureBatchOffers,
} from '../pure-sustained-policy.mjs';

function clock() {
  let time = 0;
  return {
    now: () => time,
    advance: (ms) => {
      time += ms;
    },
    async wait(ms) {
      time += ms;
      for (let turn = 0; turn < 16; turn++) await Promise.resolve();
    },
  };
}
const args = (mode = '--sustained-smoke') => [
  mode,
  '--operation',
  'uuidV4',
  '--rate',
  '5',
  '--batch',
  '8',
  '--output',
  '/private/pure-duration',
];

test('Pure helper duration modes require a declared single operation and explicit bounded load', () => {
  const short = pureSustainedPlan(args(), ['uuidV4', 'parseV4']);
  assert.equal(short.warmupSeconds, 1);
  assert.equal(short.steadySeconds, 2);
  assert.equal(short.measured, false);
  assert.equal(Object.isFrozen(short), true);
  const long = pureSustainedPlan(args('--sustained-measure'), ['uuidV4']);
  assert.equal(long.warmupSeconds, 60);
  assert.equal(long.steadySeconds, 180);
  assert.equal(long.measured, true);
  assert.equal(long.operation, 'uuidV4');
  assert.throws(() => pureSustainedPlan(args(), ['parseV4']));
  assert.throws(() => pureSustainedPlan(args(), ['uuidV4', 'uuidV4']));
});

for (const [option, values] of [
  ['--rate', ['0', '21', '1.5', '05', 'NaN']],
  ['--batch', ['0', '257', '1.5', '08', 'NaN']],
  ['--output', ['relative', '/private/../other']],
])
  for (const value of values)
    test(`Pure helper plans refuse invalid ${option} ${JSON.stringify(value)}`, () => {
      const invalid = args();
      invalid[invalid.indexOf(option) + 1] = value;
      assert.throws(() => pureSustainedPlan(invalid, ['uuidV4']));
    });

test('Pure helper batches validate every returned value and retain only numeric observations', async () => {
  const c = clock(),
    seen = [];
  let calls = 0;
  const plan = { rate: 5, batchSize: 8, seconds: 2 };
  const record = await pureBatchOffers(
    () => {
      calls++;
      c.advance(0.001);
      return 'private-result-' + calls;
    },
    (value) => {
      seen.push(value);
      c.advance(0.002);
    },
    plan,
    c,
  );
  qualifyPureBatchOffers(record, plan);
  assert.equal(calls, 80);
  assert.equal(seen.length, 80);
  assert.ok(record.elapsedMs >= 2000 && record.elapsedMs < 2001);
  assert.equal(record.individualOperationTailLatencyObserved, false);
  assert.equal(JSON.stringify(record).includes('private-result-'), false);
  assert.ok(
    record.innerBatchObservations.every(
      (entry) => entry.innerElapsedMs > 0 && entry.innerElapsedMs < 0.009,
    ),
  );
});

test('Pure helper result-check failures remain operation errors without retaining result or error text', async () => {
  const record = await pureBatchOffers(
    () => 'private-result',
    () => {
      throw new Error('private failure detail');
    },
    { rate: 5, batchSize: 8, seconds: 2 },
    clock(),
  );
  assert.equal(record.errors, 10);
  assert.equal(record.completed, 0);
  assert.equal(record.callsCompleted, 80);
  assert.equal(record.resultsValidated, 0);
  assert.equal(JSON.stringify(record).includes('private'), false);
  assert.ok(record.innerBatchObservations.every((row) => row.error));
  assert.throws(() => qualifyPureBatchOffers(record, { rate: 5, batchSize: 8, seconds: 2 }));
});

test('Pure helper async work holds the single slot and saturated offers never create queued batches', async () => {
  let release,
    calls = 0;
  const gate = new Promise((resolve) => {
      release = resolve;
    }),
    c = clock();
  const plan = { rate: 5, batchSize: 1, seconds: 2, asynchronous: true };
  const record = await pureBatchOffers(
    async () => {
      calls++;
      await gate;
      return 7;
    },
    (value) => assert.equal(value, 7),
    plan,
    {
      now: c.now,
      async wait(ms) {
        await c.wait(ms);
        if (c.now() >= 2000) release();
      },
    },
  );
  assert.equal(calls, 1);
  assert.equal(record.completed, 1);
  assert.equal(record.saturationDrops, 9);
  assert.equal(record.errors, 0);
  assert.equal(record.pending, 0);
  assert.throws(() => qualifyPureBatchOffers(record, plan));
});

test('Pure helper batches refuse unresolved work and asynchronous result checks', async () => {
  for (const [work, validate] of [
    [() => Promise.resolve(7), () => undefined],
    [() => 7, () => Promise.resolve()],
    [() => 7, () => false],
    [() => Promise.reject(new Error('private failure')), () => undefined],
  ]) {
    const record = await pureBatchOffers(
      work,
      validate,
      { rate: 5, batchSize: 1, seconds: 2 },
      clock(),
    );
    assert.equal(record.errors, 10);
    assert.equal(record.completed, 0);
    assert.throws(() => qualifyPureBatchOffers(record, { rate: 5, batchSize: 1, seconds: 2 }));
  }
});

for (const seconds of [60, 180])
  test(`Pure helper batches preserve the complete ${seconds}-second window`, async () => {
    const plan = { rate: 2, batchSize: 8, seconds },
      record = await pureBatchOffers(
        () => 7,
        (value) => assert.equal(value, 7),
        plan,
        clock(),
      );
    qualifyPureBatchOffers(record, plan);
    assert.equal(record.elapsedMs, seconds * 1000);
    assert.equal(record.callsCompleted, seconds * 16);
    assert.throws(() => qualifyPureBatchOffers({ ...record, elapsedMs: seconds * 1000 - 1 }, plan));
  });

test('Pure helper validators receive a bounded index that restarts for every batch', async () => {
  const indexes = [],
    plan = { rate: 5, batchSize: 8, seconds: 2 };
  const record = await pureBatchOffers(
    () => 7,
    (_value, index) => {
      indexes.push(index);
    },
    plan,
    clock(),
  );
  qualifyPureBatchOffers(record, plan);
  assert.deepEqual(
    indexes,
    Array.from({ length: 80 }, (_, index) => index % 8),
  );
});

test('Explicit asynchronous checks consume every result outside inner timing', async () => {
  const c = clock(),
    seen = [],
    plan = { rate: 5, batchSize: 2, seconds: 2, asynchronousValidation: true };
  const record = await pureBatchOffers(
    () => {
      c.advance(0.001);
      return 'owned-private-result';
    },
    async (value, index) => {
      await Promise.resolve();
      seen.push(index);
      assert.equal(value, 'owned-private-result');
      c.advance(5);
    },
    plan,
    {
      now: c.now,
      advance: c.advance,
      async wait(ms) {
        await c.wait(ms);
        for (let turn = 0; turn < 64; turn++) await Promise.resolve();
      },
    },
  );
  qualifyPureBatchOffers(record, plan);
  assert.equal(record.asynchronousValidation, true);
  assert.equal(record.resultsValidated, 20);
  assert.deepEqual(
    seen,
    Array.from({ length: 20 }, (_, index) => index % 2),
  );
  assert.ok(record.innerBatchObservations.every((entry) => entry.innerElapsedMs < 0.003));
  assert.ok(record.rawLatencyMs.every((value) => value >= 10));
  assert.equal(JSON.stringify(record).includes('owned-private-result'), false);
});

test('Asynchronous validation retains the only admission slot until its check settles', async () => {
  let release,
    calls = 0;
  const gate = new Promise((resolve) => {
      release = resolve;
    }),
    c = clock(),
    plan = { rate: 5, batchSize: 1, seconds: 2, asynchronousValidation: true };
  const record = await pureBatchOffers(
    () => {
      calls++;
      return 7;
    },
    async (value) => {
      await gate;
      assert.equal(value, 7);
    },
    plan,
    {
      now: c.now,
      async wait(ms) {
        await c.wait(ms);
        if (c.now() >= 2000) release();
      },
    },
  );
  assert.equal(calls, 1);
  assert.equal(record.resultsValidated, 1);
  assert.equal(record.saturationDrops, 9);
  assert.equal(record.pending, 0);
  assert.throws(() => qualifyPureBatchOffers(record, plan));
});

test('Asynchronous check failures stay private and invalid selection flags fail before calls', async () => {
  for (const validate of [
    async () => false,
    async () => {
      throw new Error('owned-private-validation-error');
    },
  ]) {
    const plan = { rate: 5, batchSize: 1, seconds: 2, asynchronousValidation: true },
      record = await pureBatchOffers(() => 7, validate, plan, clock());
    assert.equal(record.errors, 10);
    assert.equal(record.resultsValidated, 0);
    assert.equal(record.pending, 0);
    assert.equal(JSON.stringify(record).includes('owned-private-validation-error'), false);
    assert.throws(() => qualifyPureBatchOffers(record, plan));
  }
  let calls = 0;
  for (const invalid of [null, 1, 'true'])
    await assert.rejects(
      pureBatchOffers(
        () => {
          calls++;
          return 7;
        },
        () => undefined,
        {
          rate: 5,
          batchSize: 1,
          seconds: 2,
          asynchronousValidation: invalid,
        },
        clock(),
      ),
    );
  assert.equal(calls, 0);
});

/** Model qualified batches with deterministic, distinct inner and validation times. */
async function csvFixture(measured = false) {
  const plan = pureSustainedPlan(args(measured ? '--sustained-measure' : '--sustained-smoke'), [
    'uuidV4',
  ]);
  const c = clock();
  // Retire pending promise callbacks before moving the fake clock to the next offer.
  const timing = {
    now: c.now,
    async wait(ms) {
      const before = c.now();
      await c.wait(0);
      c.advance(Math.max(0, before + ms - c.now()));
    },
  };
  const loadProfile = await pureBatchOffers(
    () => {
      c.advance(0.125);
      return 'private-batch-result';
    },
    () => c.advance(0.25),
    { rate: plan.rate, batchSize: plan.batchSize, seconds: plan.steadySeconds },
    timing,
  );
  const record = {
    operation: plan.operation,
    sampleCount: loadProfile.completed,
    operationsPerBatch: plan.batchSize,
    helperCalls: loadProfile.callsCompleted,
    measured,
    releaseGate: false,
    rawLatency: {
      unit: 'batch-milliseconds',
      values: loadProfile.innerBatchObservations.map((x) => x.innerElapsedMs),
    },
    loadProfile,
  };
  return {
    plan,
    profiles: ['STANDARD', 'BASELINE', 'DETAILED', 'FRAMEWORK'].map((mode) => ({
      mode,
      measured,
      records: [structuredClone(record)],
    })),
  };
}

test('Batch CSV retains both clocks in execution order and excludes helper values', async () => {
  for (const measured of [false, true]) {
    const { plan, profiles } = await csvFixture(measured);
    const csv = pureBatchCsv(plan, profiles);
    const [header, ...lines] = csv.trimEnd().split('\n');
    assert.equal(
      header,
      'mode,operation,measured,releaseGate,batch,operationsPerBatch,innerBatchMs,endToEndBatchMs',
    );
    assert.equal(lines.length, 4 * plan.rate * plan.steadySeconds);
    assert.ok(!csv.includes('private-batch-result'));
    assert.ok(csv.endsWith('\n'));
    let index = 0;
    for (const { mode } of profiles)
      for (let batch = 1; batch <= plan.rate * plan.steadySeconds; batch++)
        assert.equal(lines[index++], [mode, 'uuidV4', measured, false, batch, 8, 1, 3].join(','));
  }
});

test('Batch CSV refuses incomplete, unqualified or inconsistent evidence before export', async () => {
  const { plan, profiles } = await csvFixture();
  assert.throws(() => pureBatchCsv(plan, profiles.slice(1)));
  for (const change of [
    (p) => {
      p.mode = '=FORMULA';
    },
    (p) => {
      p.mode = 'BASELINE';
    },
    (p) => {
      p.records[0].operation = 'other';
    },
    (p) => {
      p.records[0].releaseGate = true;
    },
    (p) => {
      p.measured = true;
    },
    (p) => {
      p.records[0].rawLatency.values[0] = 42;
    },
    (p) => {
      delete p.records[0].loadProfile.rawLatencyMs[0];
    },
    (p) => {
      p.records[0].loadProfile.rawLatencyMs[0] = Infinity;
    },
    (p) => {
      p.records[0].loadProfile.rawLatencyMs[0] = '=1';
    },
    (p) => {
      p.records[0].loadProfile.schedulingDrops = 1;
    },
    (p) => {
      p.records[0].sampleCount--;
    },
  ]) {
    const edited = structuredClone(profiles);
    change(edited[0]);
    assert.throws(() => pureBatchCsv(plan, edited));
  }
  for (const name of ['=1', 'x,y', '@function', 'a\nb']) {
    const edited = structuredClone(profiles);
    for (const p of edited) p.records[0].operation = name;
    assert.throws(() => pureBatchCsv({ ...plan, operation: name }, edited));
  }
});

test('Steady summaries separate batch latency from normalized worker CPU', () => {
  const load = {
    completed: 3,
    errors: 1,
    offered: 4,
    callsCompleted: 12,
    rawLatencyMs: [5, 15, 7],
    innerBatchObservations: [{ innerElapsedMs: 1 }, { innerElapsedMs: 8 }, { innerElapsedMs: 4 }],
  };
  const summary = summarizeSteadyBatches(load, { user: 9000, system: 3000 });
  assert.equal(summary.cpuSecondsPer1000HelperCalls, 1);
  assert.equal(summary.batchErrorRate, 0.25);
  assert.equal(summary.batchLatencyMs.p50, 4);
  assert.equal(summary.batchLatencyMs.max, 8);
  assert.equal(summary.endToEndBatchLatencyMs.p50, 7);
  assert.equal(summary.endToEndBatchLatencyMs.max, 15);
  assert.equal(summary.endToEndBatchLatencyMs.p95, 14.2);
  assert.ok(Math.abs(summary.endToEndBatchLatencyMs.p99 - 14.84) < 1e-10);
  assert.deepEqual(load.rawLatencyMs, [5, 15, 7]);
  for (const value of [-1, 0.1, NaN, Infinity, undefined]) {
    assert.throws(() => summarizeSteadyBatches(load, { user: value, system: 0 }));
    assert.throws(() => summarizeSteadyBatches(load, { user: 0, system: value }));
  }
  for (const key of ['offered', 'callsCompleted'])
    assert.throws(() => summarizeSteadyBatches({ ...load, [key]: 0 }, { user: 1, system: 2 }));
});

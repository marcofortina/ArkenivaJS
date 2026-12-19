// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, readdir, rm, stat, writeFile, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay, setImmediate } from 'node:timers/promises';
import { fingerprint } from '../mfa-privacy.mjs';
import {
  csrfModes,
  csrfPlan,
  csrfReportQualification,
  csrfOffers,
  csrfRejections,
  selectCsrfRate,
  writeCsrfObservation,
  readCsrfEnvironment,
} from '../csrf-policy.mjs';

const complete = {
  offered: 5,
  completed: 5,
  errors: 0,
  schedulingDrops: 0,
  saturationDrops: 0,
  pending: 0,
};

test('Measured CSRF plans require explicit bounded calibration and normative durations', () => {
  const plan = csrfPlan([
    '--measure',
    '--output',
    '/tmp/csrf-evidence',
    '--rates',
    '1,2,5',
    '--concurrency',
    '1',
    '--seed',
    '137',
    '--environment',
    '/tmp/environment.json',
  ]);
  assert.deepEqual(plan.profile, { warmupSeconds: 60, measuredSeconds: 180 });
  for (const rates of ['', '0', '2,1', '1,1', '51', '1,2,3,4,5', 'NaN'])
    assert.throws(() => csrfPlan(['--measure', '--output', '/tmp/evidence', '--rates', rates]));
  assert.throws(() => csrfPlan(['--measure', '--output', '/tmp/evidence']));
  assert.throws(() => csrfPlan(['--smoke', '--output', 'relative']));
  assert.throws(() => csrfPlan(['--smoke', '--output', '/tmp/evidence', '--seed', '0']));
  assert.throws(() => csrfPlan(['--smoke', '--output', '/tmp/evidence', '--output', '/tmp/other']));
});

test('Calibration never chooses different per-mode rates or hides dropped offers', () => {
  const rows = [1, 2].flatMap((rate) =>
    csrfModes.map((mode) => ({ rate, mode, record: { ...complete }, warmup: { ...complete } })),
  );
  rows.find((row) => row.rate === 2 && row.mode === 'STANDARD').record.saturationDrops = 1;
  assert.equal(selectCsrfRate([1, 2], rows), 1);
  rows.find((row) => row.rate === 1 && row.mode === 'BASELINE').record.errors = 1;
  assert.throws(() => selectCsrfRate([1, 2], rows));
  assert.throws(() =>
    selectCsrfRate(
      [1],
      rows.filter((row) => row.mode !== 'DETAILED'),
    ),
  );
});

test('Actual paced work retains failures and saturation without queues or catch-up', async () => {
  let active = 0,
    peak = 0,
    calls = 0;
  const record = await csrfOffers(
    async () => {
      active++;
      peak = Math.max(peak, active);
      calls++;
      try {
        await delay(70);
        if (calls === 2) throw Object.assign(new Error('Private failure'), { code: 'EK_TIMEOUT' });
      } finally {
        active--;
      }
    },
    50,
    1,
    1,
  );
  assert.equal(peak, 1);
  assert.equal(active, 0);
  assert.ok(record.saturationDrops > 0);
  assert.equal(record.errors, 1);
  assert.equal(record.errorClasses.EK_TIMEOUT, 1);
  assert.equal(
    record.offered,
    record.completed + record.errors + record.saturationDrops + record.schedulingDrops,
  );
  assert.equal(record.rawLatencyMs.length, record.completed);
  assert.equal(record.pending, 0);
  assert.equal(JSON.stringify(record).includes('Private failure'), false);
});

const attributes = [
  { key: 'security.http.operation', value: { stringValue: 'verify' } },
  { key: 'security.http.outcome', value: { stringValue: 'error' } },
];
function metric(count, temporality = 2, time = '20') {
  return {
    resourceMetrics: [
      {
        scopeMetrics: [
          {
            metrics: [
              {
                name: 'security.http.csrf.rejections',
                sum: {
                  aggregationTemporality: temporality,
                  dataPoints: [
                    {
                      attributes,
                      startTimeUnixNano: '10',
                      timeUnixNano: time,
                      asInt: String(count),
                    },
                  ],
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

test('Actual rejection metrics aggregate cumulative snapshots or unique deltas and reject token labels', () => {
  assert.equal(csrfRejections([metric(2), metric(7), metric(7)]), 7);
  assert.equal(csrfRejections([metric(3, 1, '20'), metric(4, 1, '30'), metric(4, 1, '30')]), 7);
  const unsafe = metric(7);
  unsafe.resourceMetrics[0].scopeMetrics[0].metrics[0].sum.dataPoints[0].attributes = [
    ...attributes,
    { key: 'csrf.token', value: { stringValue: 'private' } },
  ];
  assert.throws(() => csrfRejections([unsafe]));
  assert.throws(() => csrfRejections([metric(-1)]));
  assert.throws(() => csrfRejections([metric(1, 0)]));
  assert.throws(() => csrfRejections([metric(1, 1), metric(1, 2)]));
});

test('Exclusive private CSRF observations survive later failure and refuse secrets and fingerprints', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-csrf-observation-'));
  try {
    const secret = 'owned-ephemeral-csrf-secret-' + 'a'.repeat(48),
      fingerprints = new Set([fingerprint(secret)]);
    const observation = {
      validation: 'ACCEPTED',
      releaseGate: true,
      mode: 'BASELINE',
      report: { measured: { rawLatencyMs: [1, 2] } },
    };
    await writeCsrfObservation(directory, 'measured-baseline', observation, fingerprints);
    const file = join(directory, 'measured-baseline-observations.json');
    const raw = JSON.parse(await readFile(file, 'utf8'));
    assert.equal(raw.validation, 'UNVERIFIED');
    assert.equal(raw.releaseGate, false);
    assert.deepEqual(raw.report.measured.rawLatencyMs, [1, 2]);
    await assert.rejects(
      writeCsrfObservation(directory, 'measured-baseline', observation, fingerprints),
      { code: 'EEXIST' },
    );
    for (const value of [secret, 'Cookie: ss1.' + secret + '.suffix', fingerprint(secret)])
      await assert.rejects(
        writeCsrfObservation(directory, 'measured-framework', { report: { value } }, fingerprints),
      );
    await assert.rejects(
      writeCsrfObservation(
        directory,
        'measured-framework',
        { report: { [secret]: 'value' } },
        fingerprints,
      ),
    );
    assert.deepEqual(await readdir(directory), ['measured-baseline-observations.json']);
    assert.equal((await readFile(file, 'utf8')).includes(secret), false);
    assert.equal((await stat(file)).mode & 0o777, 0o600);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('External environment metadata is whitelisted, bounded, exact and hash-bound', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-csrf-environment-'));
  try {
    const file = join(directory, 'environment.json'),
      metadata = {
        runnerType: 'qemu-vm',
        containerImage: 'sha256:' + 'a'.repeat(64),
        containerCpuLimit: 2,
        containerMemoryBytes: 3221225472,
        containerPidsLimit: 256,
        postgresImage: 'sha256:' + 'b'.repeat(64),
        postgresVersion: '18.1',
        postgresTlsVerified: true,
        cpuGovernor: null,
      };
    await writeFile(file, JSON.stringify(metadata));
    const accepted = await readCsrfEnvironment(file);
    assert.deepEqual(accepted.metadata, metadata);
    assert.match(accepted.sha256, /^[a-f0-9]{64}$/);
    await symlink(file, join(directory, 'link.json'));
    await assert.rejects(readCsrfEnvironment(join(directory, 'link.json')));
    for (const value of [
      { ...metadata, credential: 'must-not-be-accepted' },
      { ...metadata, postgresTlsVerified: false },
      { ...metadata, containerImage: 'latest' },
      { ...metadata, containerMemoryBytes: -1 },
    ]) {
      await writeFile(file, JSON.stringify(value));
      await assert.rejects(readCsrfEnvironment(file));
    }
    await writeFile(file, Buffer.alloc(16385));
    await assert.rejects(readCsrfEnvironment(file));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('CSRF report qualification cannot promote short probes or calibration from resource presence', () => {
  for (const kind of ['verify', 'smoke', 'measure']) {
    for (const timed of [false, true]) {
      const value = csrfReportQualification(kind, timed);
      assert.equal(value.measured, kind === 'measure');
      assert.equal(
        value.classification,
        kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      );
      assert.equal(value.timed, timed);
      assert.equal(value.releaseGate, false);
    }
  }
  assert.throws(() => csrfReportQualification('other'));
  assert.throws(() => csrfReportQualification('smoke', { elapsedMs: 1 }));
});

test('Early timer wakes cannot advance CSRF offers or shorten the complete window', async () => {
  let now = 0,
    waits = 0;
  const calls = [];
  const result = await csrfOffers(
    () => {
      calls.push(now);
    },
    10,
    1,
    1,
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
  assert.equal(result.completed, 10);
  assert.equal(calls.length, 10);
  for (const name of ['errors', 'schedulingDrops', 'saturationDrops', 'pending'])
    assert.equal(result[name], 0);
  assert.ok(
    calls.every((at, index) => at >= index * 100),
    'No operation may precede its fixed offered slot',
  );
  assert.ok(result.elapsedMs >= 1000, 'The complete nominal window must elapse');
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay, setImmediate } from 'node:timers/promises';
import {
  italianEidModes,
  italianEidSustainedPlan,
  italianEidOffers,
  selectItalianEidRate,
  readItalianEidEnvironment,
} from '../italian-eid-policy.mjs';
import {
  assertItalianEidEvidence,
  italianEidIdentityMetrics,
  assertSpidFailureControls,
  assertItalianEidMetricOnlyTracing,
} from '../italian-eid-sustained.mjs';

const args = [
  '--measure',
  'spid-oidc',
  '--output',
  '/tmp/eid-evidence',
  '--environment',
  '/tmp/environment.json',
  '--rates',
];

test('Metrics-only identity tracing rejects unsolicited spans and trace payloads while retaining real metrics', () => {
  const quality = { spansStarted: 0, spansEnded: 0, activeSpans: 0 };
  assertItalianEidMetricOnlyTracing(quality, [{ resourceMetrics: [] }]);
  for (const name of Object.keys(quality))
    assert.throws(() =>
      assertItalianEidMetricOnlyTracing({ ...quality, [name]: 1 }, [{ resourceMetrics: [] }]),
    );
  assert.throws(() => assertItalianEidMetricOnlyTracing(quality, [{ resourceSpans: [] }]));
});

test('SPID failure controls require exactly one replay and malformed-trust outcome, rejecting wrong labels and overcounts', () => {
  const point = (operation, count = 1, outcome = 'federation') => ({
    name: 'spid.trust.failures',
    attributes: { 'spid.operation': operation, 'spid.outcome': outcome },
    count,
  });
  const valid = [point('consume_authentication'), point('verify_federation_trust')];
  assertSpidFailureControls(valid);
  for (const invalid of [
    [point('begin_authentication'), valid[1]],
    [point('consume_authentication', 2), valid[1]],
    [point('consume_authentication', 1, 'ok'), valid[1]],
    [valid[0]],
    [...valid, point('bootstrap')],
  ])
    assert.throws(() => assertSpidFailureControls(invalid));
});

test('Identity metric readback reconciles actual cumulative counters without duplicate exports or private labels', () => {
  const body = (count, time = '20', temporality = 2) => ({
    resourceMetrics: [
      {
        scopeMetrics: [
          {
            metrics: [
              {
                name: 'spid.handshakes',
                unit: '1',
                sum: {
                  aggregationTemporality: temporality,
                  dataPoints: [
                    {
                      attributes: [
                        { key: 'spid.operation', value: { stringValue: 'consume_authentication' } },
                        { key: 'spid.outcome', value: { stringValue: 'ok' } },
                      ],
                      asInt: String(count),
                      startTimeUnixNano: '10',
                      timeUnixNano: time,
                    },
                  ],
                },
              },
            ],
          },
        ],
      },
    ],
  });
  assert.equal(italianEidIdentityMetrics([body(2), body(5), body(5)], 'spid')[0].count, 5);
  assert.equal(
    italianEidIdentityMetrics(
      [body(2, '20', 1), body(3, '30', 1), body(3, '30', 1)],
      'spid',
    ).reduce((count, point) => count + point.count, 0),
    5,
  );
  const unsafe = body(1);
  unsafe.resourceMetrics[0].scopeMetrics[0].metrics[0].sum.dataPoints[0].attributes.push({
    key: 'subject',
    value: { stringValue: 'private' },
  });
  assert.throws(() => italianEidIdentityMetrics([unsafe], 'spid'));
});
test('eID sustained admission requires explicit bounded calibration, common concurrency and normative timing', () => {
  const plan = italianEidSustainedPlan([...args, '1,2,4', '--concurrency', '2']);
  assert.deepEqual(plan.profile, { warmupSeconds: 60, measuredSeconds: 180 });
  assert.equal(plan.concurrency, 2);
  for (const rates of ['', '0', '41', '2,1', '1,1', 'NaN', '1,2,3,4,5'])
    assert.throws(() => italianEidSustainedPlan([...args, rates]));
  assert.throws(() => italianEidSustainedPlan([...args, '1', '--concurrency', '9']));
  assert.throws(() => italianEidSustainedPlan([...args, '1', '--seed', '0']));
  assert.throws(() => italianEidSustainedPlan([...args, '1', '--rates', '2']));
  assert.throws(() => italianEidSustainedPlan(['--measure', 'cie-saml', ...args.slice(2), '1']));
});

test('eID calibration rejects a rate if any actual profile has missing, duplicate, failed or dropped work', () => {
  const complete = {
      offered: 5,
      completed: 5,
      errors: 0,
      schedulingDrops: 0,
      saturationDrops: 0,
      pending: 0,
    },
    records = [1, 2].flatMap((rate) =>
      italianEidModes.map((mode) => ({
        mode,
        rate,
        record: { ...complete },
        warmup: { ...complete },
      })),
    );
  records.find((row) => row.mode === 'STANDARD' && row.rate === 2).warmup.saturationDrops = 1;
  assert.equal(selectItalianEidRate([1, 2], records), 1);
  records.find((row) => row.mode === 'BASELINE' && row.rate === 1).record.errors = 1;
  assert.throws(() => selectItalianEidRate([1, 2], records));
  assert.throws(() => selectItalianEidRate([1], records.slice(1)));
});

test('Actual eID pacing records saturation and failures without queueing or exposing exception messages', async () => {
  let calls = 0,
    active = 0,
    peak = 0;
  const record = await italianEidOffers(
    async () => {
      const call = ++calls;
      active++;
      peak = Math.max(peak, active);
      try {
        await delay(90);
        if (call === 2)
          throw Object.assign(new Error('Private callback material'), { code: 'EK_TIMEOUT' });
      } finally {
        active--;
      }
    },
    40,
    1,
    1,
  );
  assert.equal(peak, 1);
  assert.equal(active, 0);
  assert.equal(record.errors, 1);
  assert.equal(record.errorClasses.EK_TIMEOUT, 1);
  assert.ok(record.saturationDrops > 0);
  assert.equal(
    record.offered,
    record.completed + record.errors + record.saturationDrops + record.schedulingDrops,
  );
  assert.equal(record.rawLatencyMs.length, record.completed);
  assert.equal(record.pending, 0);
  assert.equal(JSON.stringify(record).includes('Private callback material'), false);
});

test('Identity evidence rejects raw JWTs, private key material and owned private fields', () => {
  for (const value of [
    { name: 'private subject' },
    { value: 'eyJabc.defghi.jklmno' },
    { value: '-----BEGIN PRIVATE KEY-----' },
  ])
    assert.throws(() => assertItalianEidEvidence(value, ['private subject']));
  assertItalianEidEvidence({ offered: 3, completed: 3, errorClass: 'other' }, ['private subject']);
});

test('Runner metadata accepts only bounded actual fields and refuses symlink, oversized and extra private input', async () => {
  const root = await mkdtemp(join(tmpdir(), 'arkenivajs-eid-env-'));
  try {
    const file = join(root, 'environment.json'),
      link = join(root, 'alias.json'),
      value = {
        runnerType: 'qemu-container',
        imageDigest: 'sha256:' + 'a'.repeat(64),
        cpuQuota: 2,
        memoryLimitBytes: 3221225472,
        pidsLimit: 256,
      };
    await writeFile(file, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
    assert.deepEqual(await readItalianEidEnvironment(file), value);
    await symlink(file, link);
    await assert.rejects(readItalianEidEnvironment(link));
    await writeFile(file, JSON.stringify({ ...value, bearer: 'private' }));
    await assert.rejects(readItalianEidEnvironment(file));
    await writeFile(file, 'x'.repeat(8193));
    await assert.rejects(readItalianEidEnvironment(file));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Early timer wakes cannot advance eID offers or shorten the complete window', async () => {
  let now = 0,
    waits = 0;
  const calls = [];
  const result = await italianEidOffers(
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

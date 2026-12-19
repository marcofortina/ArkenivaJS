// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile, lstat, open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { countSensitiveValues, fingerprint } from './mfa-privacy.mjs';

export const csrfModes = Object.freeze(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);

/** Report qualification never changes the declared execution budget or trusts resource presence. */
export function csrfReportQualification(policy, timed = false) {
  assert.ok(['verify', 'smoke', 'measure'].includes(policy));
  assert.equal(typeof timed, 'boolean');
  const measured = policy === 'measure';
  return {
    classification: measured ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured,
    timed,
    releaseGate: false,
  };
}

/** Admission bounds constrain benchmark artifacts, never application CSRF policy. */
export function csrfPlan(args) {
  assert.ok(['--verify', '--smoke', '--measure'].includes(args[0]), 'Select a CSRF run mode');
  const options = new Map();
  for (let index = 1; index < args.length; index += 2) {
    const name = args[index];
    assert.ok(['--output', '--rates', '--concurrency', '--seed', '--environment'].includes(name));
    assert.ok(!options.has(name) && typeof args[index + 1] === 'string');
    options.set(name, args[index + 1]);
  }
  const output = options.get('--output');
  assert.ok(output && resolve(output) === output, 'Use a fresh absolute evidence directory');
  const rates = (options.get('--rates') ?? (args[0] === '--measure' ? '' : '2'))
    .split(',')
    .map(Number);
  assert.ok(rates.length >= 1 && rates.length <= 4);
  assert.ok(
    rates.every(
      (rate, index) =>
        Number.isSafeInteger(rate) &&
        rate >= 1 &&
        rate <= 50 &&
        (index === 0 || rate > rates[index - 1]),
    ),
    'Supply ascending unique calibration rates from 1 to 50',
  );
  if (args[0] === '--measure')
    for (const name of ['--concurrency', '--seed', '--environment'])
      assert.ok(
        options.has(name),
        'Measured CSRF requires explicit load, seed and environment metadata',
      );
  if (args[0] !== '--measure') assert.equal(rates.length, 1);
  const environmentFile = options.get('--environment');
  if (environmentFile !== undefined) assert.equal(resolve(environmentFile), environmentFile);
  const concurrency = Number(options.get('--concurrency') ?? 1),
    seed = Number(options.get('--seed') ?? 137);
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 16);
  assert.ok(Number.isSafeInteger(seed) && seed > 0 && seed <= 0xffffffff);
  return {
    kind: args[0].slice(2),
    environmentFile,
    output,
    rates,
    concurrency,
    seed,
    calibration: { warmupSeconds: 1, measuredSeconds: 5 },
    profile:
      args[0] === '--measure'
        ? { warmupSeconds: 60, measuredSeconds: 180 }
        : args[0] === '--smoke'
          ? { warmupSeconds: 1, measuredSeconds: 2 }
          : { warmupSeconds: 0, measuredSeconds: 0 },
  };
}

/** Fixed offers are never queued or replayed after a late or saturated interval. */
export async function csrfOffers(work, rate, seconds, concurrency, dependencies = {}) {
  const now = dependencies.now ?? (() => performance.now()),
    wait = dependencies.wait ?? delay;
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 50);
  assert.ok(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 180);
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 16);
  const offered = rate * seconds;
  assert.ok(offered <= 10000);
  const samples = [],
    pending = new Set(),
    errorClasses = {};
  let schedulingDrops = 0,
    saturationDrops = 0,
    errors = 0,
    maximumOfferLagMs = 0;
  const start = now(),
    interval = 1000 / rate;
  // Recheck timer wakes so offers and complete windows retain their deadlines.
  const waitUntil = async (deadline) => {
    let remaining = deadline - now();
    while (remaining > 0) {
      await wait(Math.ceil(remaining));
      remaining = deadline - now();
    }
  };
  for (let offer = 0; offer < offered; offer++) {
    const target = start + offer * interval;
    await waitUntil(target);
    const lag = Math.max(0, now() - target);
    maximumOfferLagMs = Math.max(maximumOfferLagMs, lag);
    if (lag > interval) {
      schedulingDrops++;
      continue;
    }
    if (pending.size >= concurrency) {
      saturationDrops++;
      continue;
    }
    const at = now();
    const task = Promise.resolve()
      .then(work)
      .then(() => {
        samples.push(now() - at);
      })
      .catch((error) => {
        errors++;
        const name = ['ETIMEDOUT', 'EK_TIMEOUT', 'ERR_ASSERTION'].includes(error?.code)
          ? error.code
          : 'other';
        errorClasses[name] = (errorClasses[name] ?? 0) + 1;
      })
      .finally(() => pending.delete(task));
    pending.add(task);
  }
  await waitUntil(start + seconds * 1000);
  await Promise.all(pending);
  return {
    offered,
    completed: samples.length,
    errors,
    errorClasses,
    schedulingDrops,
    saturationDrops,
    pending: pending.size,
    maximumOfferLagMs,
    elapsedMs: now() - start,
    offeredRatePerSecond: rate,
    concurrency,
    rawLatencyMs: samples,
  };
}

export function qualifyingCsrfLoad(record) {
  return (
    record.offered === record.completed &&
    record.errors === 0 &&
    record.schedulingDrops === 0 &&
    record.saturationDrops === 0 &&
    record.pending === 0
  );
}

/** All four modes must qualify at the same explicitly declared calibration rate. */
export function selectCsrfRate(rates, profiles) {
  const qualifying = rates.filter((rate) =>
    csrfModes.every((mode) => {
      const rows = profiles.filter((row) => row.rate === rate && row.mode === mode);
      return (
        rows.length === 1 &&
        qualifyingCsrfLoad(rows[0].record) &&
        qualifyingCsrfLoad(rows[0].warmup)
      );
    }),
  );
  assert.ok(qualifying.length, 'No common CSRF calibration rate passed all four profiles');
  return qualifying.at(-1);
}

/** Count actual OTLP counter exports, respecting cumulative versus delta temporality. */
export function csrfRejections(bodies) {
  const cumulative = new Map(),
    delta = new Map();
  for (const body of bodies)
    for (const resource of body.resourceMetrics ?? [])
      for (const scope of resource.scopeMetrics ?? [])
        for (const metric of scope.metrics ?? []) {
          if (metric.name !== 'security.http.csrf.rejections') continue;
          assert.ok(metric.sum && [1, 2].includes(metric.sum.aggregationTemporality));
          for (const point of metric.sum.dataPoints ?? []) {
            const attributes = Object.fromEntries(
              (point.attributes ?? []).map((attribute) => [
                attribute.key,
                attribute.value?.stringValue,
              ]),
            );
            assert.deepEqual(Object.keys(attributes).sort(), [
              'security.http.operation',
              'security.http.outcome',
            ]);
            assert.equal(attributes['security.http.operation'], 'verify');
            assert.equal(attributes['security.http.outcome'], 'error');
            const count = Number(point.asInt ?? point.asDouble);
            assert.ok(Number.isSafeInteger(count) && count >= 0);
            const key = JSON.stringify([
              resource.resource,
              scope.scope,
              point.attributes,
              point.startTimeUnixNano,
            ]);
            if (metric.sum.aggregationTemporality === 2)
              cumulative.set(key, Math.max(cumulative.get(key) ?? 0, count));
            else delta.set(key + ':' + point.timeUnixNano, count);
          }
        }
  assert.ok(!(cumulative.size && delta.size), 'CSRF metric temporality changed during the profile');
  return [...cumulative.values(), ...delta.values()].reduce((sum, count) => sum + count, 0);
}

export function assertCsrfPrivacy(value, privateFingerprints) {
  assert.equal(
    countSensitiveValues(value, privateFingerprints),
    0,
    'CSRF evidence contains private material',
  );
  assert.equal(
    countSensitiveValues(value, new Set([...privateFingerprints].map(fingerprint))),
    0,
    'CSRF evidence contains private comparison fingerprints',
  );
}

/** Checkpoints remain unverified even when their individual request checks have passed. */
export async function writeCsrfObservation(directory, name, observation, privateFingerprints) {
  assert.match(name, /^(?:calibration-[0-3]-|measured-)(?:baseline|framework|standard|detailed)$/);
  const raw = { ...observation, validation: 'UNVERIFIED', releaseGate: false };
  assertCsrfPrivacy(raw, privateFingerprints);
  const text =
    JSON.stringify(
      raw,
      (key, value) => {
        assertCsrfPrivacy(key, privateFingerprints);
        if (typeof value === 'string') assertCsrfPrivacy(value, privateFingerprints);
        return value;
      },
      2,
    ) + '\n';
  await writeFile(resolve(directory, name + '-observations.json'), text, {
    mode: 0o600,
    flag: 'wx',
  });
}

/** Operator metadata is bounded, whitelisted and hash-bound; it grants no runtime authority. */
export async function readCsrfEnvironment(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const initial = await lstat(path, { bigint: true });
    assert.ok(initial.isFile() && initial.size > 0n && initial.size <= 16384n);
    const before = await handle.stat({ bigint: true });
    for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'])
      assert.equal(initial[field], before[field]);
    const buffer = Buffer.alloc(16385);
    let bytes = 0;
    while (bytes < buffer.length) {
      const result = await handle.read(buffer, bytes, buffer.length - bytes, null);
      if (!result.bytesRead) break;
      bytes += result.bytesRead;
    }
    assert.ok(bytes <= 16384);
    const after = await handle.stat({ bigint: true });
    for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'])
      assert.equal(before[field], after[field]);
    assert.equal(BigInt(bytes), after.size);
    const data = buffer.subarray(0, bytes),
      value = JSON.parse(data.toString('utf8'));
    assert.deepEqual(
      Object.keys(value).sort(),
      [
        'containerCpuLimit',
        'containerImage',
        'containerMemoryBytes',
        'containerPidsLimit',
        'cpuGovernor',
        'postgresImage',
        'postgresTlsVerified',
        'postgresVersion',
        'runnerType',
      ].sort(),
    );
    for (const name of ['containerImage', 'postgresImage'])
      assert.match(value[name], /^(?:[A-Za-z0-9._/:@-]{1,200}@)?sha256:[a-f0-9]{64}$/);
    for (const name of ['runnerType', 'postgresVersion'])
      assert.ok(
        typeof value[name] === 'string' && /^[A-Za-z0-9 ._()+/-]{1,200}$/.test(value[name]),
      );
    assert.ok(value.cpuGovernor === null || /^[a-z-]{1,40}$/.test(value.cpuGovernor));
    for (const [name, maximum] of [
      ['containerCpuLimit', 128],
      ['containerMemoryBytes', 68719476736],
      ['containerPidsLimit', 16384],
    ])
      assert.ok(Number.isSafeInteger(value[name]) && value[name] > 0 && value[name] <= maximum);
    assert.equal(value.postgresTlsVerified, true);
    return { metadata: value, sha256: createHash('sha256').update(data).digest('hex') };
  } finally {
    await handle.close();
  }
}

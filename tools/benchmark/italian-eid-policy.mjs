// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { isAbsolute } from 'node:path';
import { captureFile } from '../../scripts/file-capture.mjs';

export const italianEidModes = Object.freeze(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);

/** Admission bounds apply to this controlled comparison, not public identity settings. */
export function italianEidSustainedPlan(args) {
  assert.equal(args[0], '--measure');
  assert.ok(['spid-oidc', 'cie-oidc'].includes(args[1]));
  const options = new Map();
  for (let index = 2; index < args.length; index += 2) {
    assert.ok(
      ['--output', '--rates', '--concurrency', '--seed', '--environment'].includes(args[index]),
    );
    assert.ok(!options.has(args[index]) && typeof args[index + 1] === 'string');
    options.set(args[index], args[index + 1]);
  }
  const rates = (options.get('--rates') ?? '').split(',').map(Number),
    concurrency = Number(options.get('--concurrency') ?? 1),
    seed = Number(options.get('--seed') ?? 137);
  assert.ok(rates.length >= 1 && rates.length <= 4);
  assert.ok(
    rates.every(
      (rate, index) =>
        Number.isSafeInteger(rate) &&
        rate >= 1 &&
        rate <= 40 &&
        (index === 0 || rate > rates[index - 1]),
    ),
    'Supply ascending unique eID rates from 1 to 40',
  );
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 8);
  assert.ok(Number.isSafeInteger(seed) && seed >= 1 && seed <= 0xffffffff);
  assert.equal(typeof options.get('--output'), 'string');
  assert.ok(isAbsolute(options.get('--output')));
  assert.ok(
    typeof options.get('--environment') === 'string' && isAbsolute(options.get('--environment')),
  );
  return {
    system: args[1].split('-')[0],
    output: options.get('--output'),
    environmentFile: options.get('--environment'),
    rates,
    concurrency,
    seed,
    calibration: { warmupSeconds: 1, measuredSeconds: 5 },
    profile: { warmupSeconds: 60, measuredSeconds: 180 },
  };
}

/** An operator supplies bounded actual runner identity, never inherited arbitrary environment. */
export async function readItalianEidEnvironment(path) {
  assert.ok(typeof path === 'string' && isAbsolute(path));
  const captured = await captureFile(
    path,
    8192,
    'The eID environment manifest is not a stable bounded regular file',
  );
  try {
    const value = JSON.parse(captured.bytes.toString('utf8'));
    assert.ok(value && typeof value === 'object' && !Array.isArray(value));
    assert.deepEqual(Object.keys(value).sort(), [
      'cpuQuota',
      'imageDigest',
      'memoryLimitBytes',
      'pidsLimit',
      'runnerType',
    ]);
    assert.ok(
      ['dedicated-host', 'qemu-container', 'qemu-native', 'shared-host'].includes(value.runnerType),
    );
    assert.ok(value.imageDigest === null || /^sha256:[a-f0-9]{64}$/.test(value.imageDigest));
    assert.ok(
      value.cpuQuota === null ||
        (Number.isFinite(value.cpuQuota) && value.cpuQuota > 0 && value.cpuQuota <= 256),
    );
    for (const key of ['memoryLimitBytes', 'pidsLimit'])
      assert.ok(value[key] === null || (Number.isSafeInteger(value[key]) && value[key] > 0));
    return Object.freeze(value);
  } finally {
    captured.bytes.fill(0);
  }
}

/** Offers are independent of completion; late and saturated work is counted, never queued. */
export async function italianEidOffers(work, rate, seconds, concurrency) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 40);
  assert.ok(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 180);
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 8);
  const offered = rate * seconds,
    start = performance.now(),
    interval = 1000 / rate,
    pending = new Set(),
    rawLatencyMs = [],
    errorClasses = {};
  let errors = 0,
    schedulingDrops = 0,
    saturationDrops = 0,
    maximumOfferLagMs = 0;
  for (let offer = 0; offer < offered; offer++) {
    const target = start + offer * interval;
    if (target > performance.now()) await delay(target - performance.now());
    const lag = Math.max(0, performance.now() - target);
    maximumOfferLagMs = Math.max(maximumOfferLagMs, lag);
    if (lag > interval) {
      schedulingDrops++;
      continue;
    }
    if (pending.size >= concurrency) {
      saturationDrops++;
      continue;
    }
    const began = performance.now();
    const task = Promise.resolve()
      .then(work)
      .then(() => rawLatencyMs.push(performance.now() - began))
      .catch((error) => {
        errors++;
        const name = ['ETIMEDOUT', 'ERR_ASSERTION', 'EK_TIMEOUT'].includes(error?.code)
          ? error.code
          : 'other';
        errorClasses[name] = (errorClasses[name] ?? 0) + 1;
      })
      .finally(() => pending.delete(task));
    pending.add(task);
  }
  if (start + seconds * 1000 > performance.now())
    await delay(start + seconds * 1000 - performance.now());
  await Promise.all(pending);
  return {
    offered,
    completed: rawLatencyMs.length,
    errors,
    errorClasses,
    schedulingDrops,
    saturationDrops,
    pending: pending.size,
    maximumOfferLagMs,
    elapsedMs: performance.now() - start,
    offeredRatePerSecond: rate,
    concurrency,
    rawLatencyMs,
  };
}

export function qualifyingItalianEidLoad(record) {
  return (
    record.offered === record.completed &&
    record.errors === 0 &&
    record.schedulingDrops === 0 &&
    record.saturationDrops === 0 &&
    record.pending === 0
  );
}

export function selectItalianEidRate(rates, records) {
  const candidates = rates.filter((rate) =>
    italianEidModes.every((mode) => {
      const matching = records.filter((row) => row.mode === mode && row.rate === rate);
      return (
        matching.length === 1 &&
        qualifyingItalianEidLoad(matching[0].record) &&
        qualifyingItalianEidLoad(matching[0].warmup)
      );
    }),
  );
  assert.ok(candidates.length, 'No common eID calibration rate passed all four profiles');
  return candidates.at(-1);
}

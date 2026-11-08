// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { isAbsolute, resolve } from 'node:path';

const capacityFailures = new WeakMap();
const modes = ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'];
const providerCalls = {
  'hmac.digest': 57,
  'store.read': 165,
  'store.compareAndSet': 55,
  'hmac.verify': 55,
  'authority.require': 55,
};

/** Capture only numerical offered-load failures; provider and privacy failures remain fatal. */
export function apiKeyOfferedLoadFailure(record) {
  const error = new Error(
    'Credential smoke incomplete: errors=' +
      record.errors +
      ', saturated=' +
      record.saturationDrops +
      ', late=' +
      record.schedulingDrops,
  );
  const values = ['completedOperations', 'saturationDrops', 'schedulingDrops'];
  if (
    record.errors === 0 &&
    record.offeredOperations === 50 &&
    Number.isSafeInteger(record.offeredRatePerSecond) &&
    record.offeredRatePerSecond >= 1 &&
    record.offeredRatePerSecond <= 25 &&
    record.concurrency === 1 &&
    record.warmupOperations === 5 &&
    values.every(
      (name) => Number.isSafeInteger(record[name]) && record[name] >= 0 && record[name] <= 50,
    ) &&
    values.reduce((sum, name) => sum + record[name], 0) === 50 &&
    record.saturationDrops + record.schedulingDrops > 0
  ) {
    capacityFailures.set(
      error,
      Object.freeze(
        Object.fromEntries([...values, 'offeredRatePerSecond'].map((name) => [name, record[name]])),
      ),
    );
  }
  return error;
}

export function apiKeyOfferedLoadDetails(error) {
  return error && (typeof error === 'object' || typeof error === 'function')
    ? capacityFailures.get(error)
    : undefined;
}

/** Every candidate is declared up front; the coordinator never changes rates in response to a failure. */
export function parseApiKeyCalibrationArguments(args) {
  assert.ok(Array.isArray(args) && args.length === 4);
  const options = new Map();
  for (let index = 0; index < args.length; index += 2) {
    assert.ok(['--rates', '--output'].includes(args[index]) && !options.has(args[index]));
    assert.equal(typeof args[index + 1], 'string');
    options.set(args[index], args[index + 1]);
  }
  const encoded = options.get('--rates'),
    output = options.get('--output');
  assert.ok(typeof encoded === 'string' && encoded.length > 0 && encoded.length <= 64);
  const parts = encoded.split(','),
    rates = parts.map(Number);
  assert.ok(rates.length >= 1 && rates.length <= 5 && new Set(rates).size === rates.length);
  assert.ok(
    rates.every(
      (rate, index) =>
        Number.isSafeInteger(rate) && rate >= 1 && rate <= 25 && String(rate) === parts[index],
    ),
  );
  assert.ok(typeof output === 'string' && isAbsolute(output) && resolve(output) === output);
  return Object.freeze({ rates: Object.freeze(rates), output });
}

/** Accepted candidates retain all original positive-corpus count, export and durability gates. */
export function qualifyApiKeyCalibrationCandidate(report, rate) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 25);
  assert.equal(report.scenarioId, 'apikey-calibration-candidate');
  assert.equal(report.calibrationCandidate, true);
  assert.equal(report.declaredRatePerSecond, rate);
  assert.equal(report.historicalOriginal25RateResultsReclassified, false);
  assert.equal(report.classification, 'FUNCTIONAL_PROBE');
  assert.equal(report.measured, false);
  assert.equal(report.releaseGate, false);
  assert.equal(report.profiles.length, 4);
  assert.deepEqual(report.profiles.map((profile) => profile.mode).sort(), [...modes].sort());
  for (const profile of report.profiles) {
    const record = profile.record;
    assert.equal(record.offeredRatePerSecond, rate);
    assert.equal(record.calibrationCandidate, true);
    assert.equal(record.offeredOperations, 50);
    assert.equal(record.completedOperations, 50);
    assert.equal(record.warmupOperations, 5);
    assert.equal(record.concurrency, 1);
    assert.equal(record.errors + record.saturationDrops + record.schedulingDrops, 0);
    assert.ok(record.elapsedMs >= 50000 / rate);
    assert.equal(record.latencyMs.samples.length, 50);
    assert.ok(record.latencyMs.samples.every((value) => Number.isFinite(value) && value >= 0));
    assert.equal(profile.providerCalls, 387);
    assert.deepEqual(profile.parentProcessResources.providerCalls, providerCalls);
    assert.equal(profile.parentProcessResources.durableAttemptIncrements, 55);
    assert.equal(profile.diagnosticCapture.sensitiveValueFindings, 0);
    for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
      assert.equal(profile.telemetry[key], 0);
  }
}

/** Stop on operational/security failures; retain capacity rejections without treating them as acceptance. */
export async function collectApiKeyCalibrationCandidates(rates, run) {
  assert.ok(
    Array.isArray(rates) &&
      rates.length >= 1 &&
      rates.length <= 5 &&
      new Set(rates).size === rates.length,
  );
  assert.ok(rates.every((rate) => Number.isSafeInteger(rate) && rate >= 1 && rate <= 25));
  assert.equal(typeof run, 'function');
  const declaredRates = Object.freeze([...rates]),
    candidates = [];
  for (const rate of declaredRates) {
    try {
      const report = await run(rate);
      qualifyApiKeyCalibrationCandidate(report, rate);
      candidates.push({ rate, qualified: true, rawSamples: 200, warmupOperations: 20 });
    } catch (error) {
      const details = apiKeyOfferedLoadDetails(error),
        capacity = details?.offeredRatePerSecond === rate ? details : undefined;
      candidates.push(
        capacity
          ? { rate, qualified: false, reason: 'offered-load', ...capacity }
          : { rate, qualified: false, reason: 'operational-or-validation-failure' },
      );
      if (!capacity) return { completed: false, selectedCommonRate: null, candidates };
    }
  }
  const accepted = candidates
    .filter((candidate) => candidate.qualified)
    .map((candidate) => candidate.rate);
  return {
    completed: true,
    selectedCommonRate: accepted.length ? Math.max(...accepted) : null,
    candidates,
  };
}

/** Intersect observed accepted rates; transient rejection need not be monotonic across runtimes. */
export function commonApiKeyCalibrationRate(reports) {
  assert.ok(Array.isArray(reports) && reports.length > 0 && reports.length <= 3);
  let common;
  for (const report of reports) {
    assert.equal(report.completed, true);
    assert.ok(
      Array.isArray(report.candidates) &&
        report.candidates.length >= 1 &&
        report.candidates.length <= 5,
    );
    assert.ok(
      report.candidates.every(
        (candidate) =>
          typeof candidate.qualified === 'boolean' &&
          Number.isSafeInteger(candidate.rate) &&
          candidate.rate >= 1 &&
          candidate.rate <= 25,
      ),
    );
    assert.equal(
      new Set(report.candidates.map((candidate) => candidate.rate)).size,
      report.candidates.length,
    );
    const qualified = new Set(
      report.candidates
        .filter((candidate) => candidate.qualified)
        .map((candidate) => candidate.rate),
    );
    common =
      common === undefined ? qualified : new Set([...common].filter((rate) => qualified.has(rate)));
  }
  return common.size ? Math.max(...common) : null;
}

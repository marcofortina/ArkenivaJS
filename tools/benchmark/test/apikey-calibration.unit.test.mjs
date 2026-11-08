// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, access, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setImmediate } from 'node:timers/promises';
import { parseApiKeyBenchmarkArguments } from '../apikey-provider-timings.mjs';
import {
  apiKeyOfferedLoadFailure,
  apiKeyOfferedLoadDetails,
  parseApiKeyCalibrationArguments,
  qualifyApiKeyCalibrationCandidate,
  collectApiKeyCalibrationCandidates,
  commonApiKeyCalibrationRate,
} from '../apikey-calibration-policy.mjs';

function report(rate) {
  return {
    scenarioId: 'apikey-calibration-candidate',
    calibrationCandidate: true,
    declaredRatePerSecond: rate,
    historicalOriginal25RateResultsReclassified: false,
    classification: 'FUNCTIONAL_PROBE',
    measured: false,
    releaseGate: false,
    profiles: ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].map((mode) => ({
      mode,
      providerCalls: 387,
      record: {
        offeredRatePerSecond: rate,
        calibrationCandidate: true,
        offeredOperations: 50,
        completedOperations: 50,
        warmupOperations: 5,
        concurrency: 1,
        errors: 0,
        saturationDrops: 0,
        schedulingDrops: 0,
        elapsedMs: 50000 / rate,
        latencyMs: { samples: Array(50).fill(1) },
      },
      parentProcessResources: {
        durableAttemptIncrements: 55,
        providerCalls: {
          'hmac.digest': 57,
          'store.read': 165,
          'store.compareAndSet': 55,
          'hmac.verify': 55,
          'authority.require': 55,
        },
      },
      diagnosticCapture: { sensitiveValueFindings: 0 },
      telemetry: { droppedSpans: 0, droppedMetrics: 0, exportFailures: 0 },
    })),
  };
}
const capacityRecord = (rate) => ({
  offeredRatePerSecond: rate,
  offeredOperations: 50,
  completedOperations: 49,
  saturationDrops: 1,
  schedulingDrops: 0,
  errors: 0,
  concurrency: 1,
  warmupOperations: 5,
});

test('Calibration rates are finite, unique, canonical and declared without changing ordinary smoke arguments', () => {
  const plan = parseApiKeyCalibrationArguments(['--rates', '25,10,5', '--output', '/owned/out']);
  assert.deepEqual(plan, { rates: [25, 10, 5], output: '/owned/out' });
  assert.ok(Object.isFrozen(plan) && Object.isFrozen(plan.rates));
  for (const rates of ['', '0', '26', '1.0', '01', '1e1', 'NaN', '5,5', '1,2,3,4,5,6', '5, 10'])
    assert.throws(() =>
      parseApiKeyCalibrationArguments(['--rates', rates, '--output', '/owned/out']),
    );
  for (const args of [
    [],
    ['--rates', '5', '--rates', '10'],
    ['--rates', '5', '--output', 'relative'],
    ['--rates', '5', '--output', '/owned/../out'],
    ['--full', '5', '--output', '/owned/out'],
  ])
    assert.throws(() => parseApiKeyCalibrationArguments(args));
  assert.deepEqual(parseApiKeyBenchmarkArguments(['--smoke', '/owned/out']), {
    directory: '/owned/out',
  });
  for (const rate of [1, 5, 10, 25])
    assert.deepEqual(
      parseApiKeyBenchmarkArguments(['--calibration-rate', String(rate), '/owned/out']),
      { directory: '/owned/out', calibrationRate: rate },
    );
  for (const rate of ['0', '26', '01', '5.0', 'Infinity'])
    assert.throws(() => parseApiKeyBenchmarkArguments(['--calibration-rate', rate, '/owned/out']));
});

test('Accepted candidates preserve every original callback, provider, privacy and export gate', () => {
  qualifyApiKeyCalibrationCandidate(report(5), 5);
  const alterations = [
    (v) => {
      v.historicalOriginal25RateResultsReclassified = true;
    },
    (v) => {
      v.profiles[0].record.completedOperations = 49;
    },
    (v) => {
      v.profiles[0].record.offeredRatePerSecond = 25;
    },
    (v) => {
      v.profiles[0].record.warmupOperations = 4;
    },
    (v) => {
      v.profiles[0].record.elapsedMs--;
    },
    (v) => {
      v.profiles[0].record.latencyMs.samples[0] = NaN;
    },
    (v) => {
      v.profiles[0].providerCalls--;
    },
    (v) => {
      v.profiles[0].parentProcessResources.providerCalls['store.read']--;
    },
    (v) => {
      v.profiles[0].parentProcessResources.durableAttemptIncrements--;
    },
    (v) => {
      v.profiles[0].diagnosticCapture.sensitiveValueFindings++;
    },
    (v) => {
      v.profiles[0].telemetry.exportFailures++;
    },
    (v) => {
      v.profiles[0].mode = 'STANDARD';
    },
  ];
  for (const alter of alterations) {
    const value = report(5);
    alter(value);
    assert.throws(() => qualifyApiKeyCalibrationCandidate(value, 5));
  }
});

test('Only complete zero-error capacity losses receive bounded numerical provenance', () => {
  const error = apiKeyOfferedLoadFailure(capacityRecord(25));
  assert.deepEqual(apiKeyOfferedLoadDetails(error), {
    completedOperations: 49,
    saturationDrops: 1,
    schedulingDrops: 0,
    offeredRatePerSecond: 25,
  });
  assert.ok(Object.isFrozen(apiKeyOfferedLoadDetails(error)));
  assert.equal(
    apiKeyOfferedLoadDetails(
      Object.assign(new Error('private'), { code: 'ERR_APIKEY_OFFERED_LOAD' }),
    ),
    undefined,
  );
  for (const change of [
    { errors: 1 },
    { concurrency: 2 },
    { warmupOperations: 0 },
    { offeredRatePerSecond: 0 },
    { completedOperations: 48 },
    { offeredOperations: 51 },
  ])
    assert.equal(
      apiKeyOfferedLoadDetails(apiKeyOfferedLoadFailure({ ...capacityRecord(25), ...change })),
      undefined,
    );
});

test('Predeclared candidates run serially and retain a rejected rate without adapting or retrying it', async () => {
  const rates = [25, 10, 5],
    calls = [];
  let active = 0,
    peak = 0;
  const result = await collectApiKeyCalibrationCandidates(rates, async (rate) => {
    calls.push(rate);
    peak = Math.max(peak, ++active);
    try {
      await setImmediate();
      if (rate === 25) {
        rates[1] = 1;
        throw apiKeyOfferedLoadFailure(capacityRecord(rate));
      }
      return report(rate);
    } finally {
      active--;
    }
  });
  assert.deepEqual(calls, [25, 10, 5]);
  assert.equal(peak, 1);
  assert.equal(result.completed, true);
  assert.equal(result.selectedCommonRate, 10);
  assert.equal(result.candidates[0].reason, 'offered-load');
  assert.deepEqual(
    result.candidates.map((candidate) => candidate.qualified),
    [false, true, true],
  );
});

test('Provider, forged-error, wrong-rate and result-validation failures stop calibration without exposing details', async () => {
  for (const failure of [
    new Error('owned-private-failure'),
    Object.assign(new Error('owned-private-failure'), { code: 'ERR_APIKEY_OFFERED_LOAD' }),
    apiKeyOfferedLoadFailure(capacityRecord(25)),
  ]) {
    let calls = 0;
    const result = await collectApiKeyCalibrationCandidates([10, 5], async () => {
      calls++;
      throw failure;
    });
    assert.equal(calls, 1);
    assert.equal(result.completed, false);
    assert.equal(result.selectedCommonRate, null);
    assert.equal(JSON.stringify(result).includes('owned-private-failure'), false);
  }
  const invalid = await collectApiKeyCalibrationCandidates([10, 5], async () => report(25));
  assert.equal(invalid.completed, false);
  assert.equal(invalid.candidates.length, 1);
});

test('Cross-runtime selection intersects actual accepted rates without assuming monotonic capacity', () => {
  const observed = (pairs) => ({
    completed: true,
    candidates: pairs.map(([rate, qualified]) => ({ rate, qualified })),
  });
  assert.equal(
    commonApiKeyCalibrationRate([
      observed([
        [5, true],
        [10, false],
        [25, true],
      ]),
      observed([
        [5, true],
        [10, true],
        [25, false],
      ]),
    ]),
    5,
  );
  assert.equal(commonApiKeyCalibrationRate([observed([[5, true]]), observed([[10, true]])]), null);
  for (const values of [
    [],
    [{ completed: false }],
    [observed([[Infinity, true]])],
    [
      observed([
        [5, true],
        [5, false],
      ]),
    ],
  ])
    assert.throws(() => commonApiKeyCalibrationRate(values));
});

test('Importing the credential benchmark exposes a scoped runner without starting a database fixture', async () => {
  const loaded = await import('../apikey.mjs');
  assert.equal(typeof loaded.runApiKeyBenchmark, 'function');
});

test('Calibration refuses missing authority and source-local evidence before allocating fixtures', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-key-calibration-')),
    script = fileURLToPath(new URL('../apikey-calibration.mjs', import.meta.url)),
    root = fileURLToPath(new URL('../../../', import.meta.url));
  const env = { ...process.env };
  delete env.ARKENIVA_APIKEY_CALIBRATION_DISPOSABLE;
  try {
    const output = join(directory, 'refused');
    await assert.rejects(
      promisify(execFile)(process.execPath, [script, '--rates', '5,10', '--output', output], {
        env,
        timeout: 10000,
        maxBuffer: 65536,
      }),
    );
    await assert.rejects(access(output), { code: 'ENOENT' });
    const alias = join(directory, 'source');
    await symlink(root, alias, 'dir');
    const name = 'forbidden-' + basename(directory);
    await assert.rejects(
      promisify(execFile)(
        process.execPath,
        [script, '--rates', '5', '--output', join(alias, name)],
        {
          timeout: 10000,
          maxBuffer: 65536,
          env: {
            ...env,
            ARKENIVA_APIKEY_CALIBRATION_DISPOSABLE: '1',
            ARKENIVA_POSTGRES_DISPOSABLE: '1',
            DATABASE_URL: 'postgresql://127.0.0.1:1/not-used?sslmode=verify-full',
          },
        },
      ),
    );
    await assert.rejects(access(join(root, name)), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

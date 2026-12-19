// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { runPureComparison } from './pure-comparison.mjs';
import { passwordWindowOperations } from './password-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { startPasswordFixture } from './password-fixture.mjs';
import {
  passwordPolicy,
  passwordIterations,
  passwordWarmupIterations,
} from './password-workload.mjs';
const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, passwordWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'Password offers require one checked verification');
if (plan)
  assert.ok(
    plan.rate <= 16,
    'Positive password windows must stay within the existing durable budget',
  );
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use a declared password comparison mode with a fresh absolute external report directory',
);
const authority = await startPasswordFixture(checkedWindow || args[0] === '--smoke');
try {
  let windowObservation;
  const report = await runPureComparison(
    {
      scenarioId: 'password-native-functional-comparison',
      observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
      sustainedOperations: passwordWindowOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion(records) {
              const framework = records.filter((row) => row.mode !== 'BASELINE');
              const checked = framework.reduce((sum, row) => {
                assert.equal(
                  row.completion.checkedVerifications,
                  row.completion.sampledVerifications + row.completion.warmupVerifications,
                );
                return sum + row.completion.checkedVerifications;
              }, 0);
              windowObservation = await authority.verifyWindowed(15 + checked);
            },
          }
        : {}),
      fixture: checkedWindow ? { ...authority.fixture, checkedWindow: true } : authority.fixture,
      privacyValues: [
        ...Object.values(authority.fixture).filter((value) => typeof value === 'string'),
        '$argon2id$',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./password-worker.mjs', import.meta.url),
      inputs: {
        operations: ['hash', 'verify', 'needsRehash'],
        nativeBackend: 'argon2@0.45.1',
        memoryCostKiB: passwordPolicy.memoryCostKiB,
        timeCost: passwordPolicy.timeCost,
        parallelism: passwordPolicy.parallelism,
        concurrency: 1,
        samplingSupported: true,
        measuredOperation: 'Positive verification against one current untimed native PHC',
        samplesPerProfile: args[0] === '--smoke' ? passwordIterations : 0,
        warmupPerProfile: args[0] === '--smoke' ? passwordWarmupIterations : 0,
        actualDurableBudget: true,
      },
      observationCoverage: checkedWindow
        ? 'Actual current-PHC Argon2id verification with unchanged parameters and real SQL budget reservations for public profiles. Every result must be positive and current; callback completion, validation and active counters reconcile. Independent PHC and SQL read/CAS/commit/quota checks must pass before the final report. STANDARD/DETAILED sampling is .1/1; no private results accumulate.'
        : 'Actual native Argon2id hash/verification and public service with real SQL budget updates in four isolated profiles. Optional100-sample20-warmup smoke verifies the same current PHC, created outside timing, and privately checks480 positive/no-rehash results. Parent independently requires375 successful SQL reservations and750 store calls, including15 original verification reservations. Actual standard/detailed exports checked without plaintext, PHCs, credentials or provider endpoints.',
      limitations: checkedWindow
        ? 'Controlled existing test KDF policy, not a production calibration. Native verification omits the public durable budget policy. Inner verification latency includes public bridge/SQL awaits; result validation is outside the inner timer. Worker and supervised lifecycle resources exclude the parent provider and PostgreSQL server. Reset authority/committer operations remain denied. No admission parity, full end-to-end resource accounting, production KDF recommendation, queue-capacity, calibrated overhead/memory, repeated campaign, soak or release claim.'
        : 'Bounded valid KDF corpus only, not policy calibration. Timed work verifies a fixed valid PHC and includes the public durable budget calls via an owned loopback bridge; bare Argon2 does not. No native/framework admission-policy parity or hash-generation timing claim. Reset/authority/committer ports deny all operations. Worker process CPU includes actual native KDF threads; parent provider/SQL client and PostgreSQL server resources are excluded and unknown. No production KDF recommendation, complete end-to-end resource parity, calibrated memory budget, queue-saturation measurement, five repetitions or one-hour soak acceptance.',
    },
    args,
  );
  const frameworkSamples = report.records
    .filter((row) => row.mode !== 'BASELINE')
    .reduce((sum, row) => {
      assert.equal(
        row.completion.checkedVerifications,
        row.completion.sampledVerifications + row.completion.warmupVerifications,
      );
      return sum + row.completion.checkedVerifications;
    }, 0);
  const persistedBudget = checkedWindow
    ? windowObservation.persistedBudget
    : await authority.durableCount();
  assert.equal(persistedBudget, 15 + frameworkSamples);
  assert.equal(authority.state.completedCalls, 2 * persistedBudget);
  const observation = checkedWindow
    ? windowObservation
    : args[0] === '--smoke'
      ? await authority.verifySampled(persistedBudget)
      : {
          persistedBudget,
          completedStoreCalls: authority.state.completedCalls,
          releaseGate: false,
        };
  const encoded = JSON.stringify(observation, null, 2) + '\n';
  for (const value of Object.values(authority.fixture).filter((value) => typeof value === 'string'))
    assert.equal(encoded.includes(value), false);
  await writeFile(resolve(plan?.output ?? args[1], 'durable-observation.json'), encoded, {
    mode: 0o600,
    flag: 'wx',
  });
} finally {
  await authority.close();
}

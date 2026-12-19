// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureComparison } from './pure-comparison.mjs';
import { sqlQueryConnection } from './sql-query-workload.mjs';
import { sqlQueryWindowOperations } from './sql-query-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, sqlQueryWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'SQL offers require one completed bound query');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);

assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'Use only an explicitly owned disposable PostgreSQL fixture',
);
assert.ok(
  process.env.ARKENIVA_POSTGRES_URL,
  'The private PostgreSQL fixture environment is required',
);
const fixture = {
  url: process.env.ARKENIVA_POSTGRES_URL,
  marker: "owned-sql-private-value ' ; --",
  exact: '9007199254740993',
};
const { url } = sqlQueryConnection(fixture);
if (checkedWindow) fixture.checkedWindow = true;
await runPureComparison(
  {
    sustainedOperations: sqlQueryWindowOperations,
    ...(checkedWindow
      ? {
          superviseProcessTree: true,
          resourceProfile: 'sustained',
          profileTimeoutMs: plan.measured ? 300000 : 30000,
        }
      : {}),
    scenarioId: 'sql-native-postgres-query-comparison',
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    fixture,
    privacyValues: [
      ...Object.values(fixture).filter((value) => typeof value === 'string'),
      decodeURIComponent(url.username),
      decodeURIComponent(url.password),
      url.searchParams.get('sslrootcert'),
      '127.0.0.1',
      'localhost',
    ],
    privacyField: 'inputOccurrences',
    worker: new URL('./sql-query-worker.mjs', import.meta.url),
    inputs: {
      nativeBackend: 'pg@8.23.1 and pg-cursor@2.22.1',
      operation: 'queryOne',
      poolMax: 2,
      samplesPerOperation: checkedWindow ? plan.rate * plan.steadySeconds : 100,
      warmupIterations: checkedWindow ? plan.rate * plan.warmupSeconds : 20,
      concurrency: 1,
    },
    observationCoverage: checkedWindow
      ? 'Every fixed offer awaits an actual verified-TLS PostgreSQL queryOne result and checks the exact row with repeated named bindings and quoted marker data. Warmup and steady completions reconcile with bounded numeric counters. Native pool inspection confirms no queued or retained checkout; complete supervised worker retirement is mandatory. Original bigint precision and named/positional binding controls remain untimed. STANDARD/DETAILED sampling is .1/1.'
      : 'Actual verified-TLS PostgreSQL named/positional bound rows, repeated parameters and bigint text precision in four isolated profiles. Native pool readback confirms no queued or retained checkout; real SDK exports exclude bindings and connection data.',
    limitations:
      'Fixed read-only SELECT corpus. Native baseline matches explicit session reset/UTF8 policy and bounded two-row cursor cleanup but omits framework capture, bind compilation, fingerprinting, admission, cancellation and lifecycle policy. No SQL parser is replaced by text substitution. No transaction, write outcome, server CPU, all-driver, dedicated-runner budget, five repetitions or one-hour soak acceptance.',
  },
  args,
);

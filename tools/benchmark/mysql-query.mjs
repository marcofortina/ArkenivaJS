// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureComparison } from './pure-comparison.mjs';
import { mysqlQueryConnection } from './mysql-query-workload.mjs';
import { mysqlQueryWindowOperations } from './mysql-query-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, mysqlQueryWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'MySQL offers require one completed prepared query');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);

assert.equal(
  process.env.ARKENIVA_MYSQL_DISPOSABLE,
  '1',
  'Use only the explicitly owned disposable MySQL fixture',
);
const fixture = {
  url: process.env.ARKENIVA_MYSQL_URL,
  marker: "owned-mysql-private-value-π ' ; --",
  exact: '9007199254740993',
};
const url = mysqlQueryConnection(fixture);
if (checkedWindow) fixture.checkedWindow = true;
await runPureComparison(
  {
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    sustainedOperations: mysqlQueryWindowOperations,
    ...(checkedWindow
      ? {
          superviseProcessTree: true,
          resourceProfile: 'sustained',
          profileTimeoutMs: plan.measured ? 300000 : 30000,
        }
      : {}),
    scenarioId: 'mysql-native-prepared-query-comparison',
    fixture,
    privacyValues: [
      ...Object.values(fixture).filter((value) => typeof value === 'string'),
      decodeURIComponent(url.username),
      decodeURIComponent(url.password),
      url.searchParams.get('sslca'),
      '127.0.0.1',
      'localhost',
    ],
    privacyField: 'inputOccurrences',
    worker: new URL('./mysql-query-worker.mjs', import.meta.url),
    inputs: {
      nativeBackend: 'mysql2@3.24.6',
      operation: 'queryOne',
      poolMax: 2,
      samplesPerOperation: checkedWindow ? plan.rate * plan.steadySeconds : 100,
      warmupIterations: checkedWindow ? plan.rate * plan.warmupSeconds : 20,
      concurrency: 1,
    },
    observationCoverage: checkedWindow
      ? 'Every fixed offer awaits an actual verified-TLS MySQL prepared query and checks the exact row, repeated bindings, quoted Unicode marker and native bigint text. Numeric completions are bounded and tracked checkout, pending acquisition, observer and cleanup failures must all be zero. Native pool totals remain unavailable rather than invented. Complete supervised worker retirement is mandatory; STANDARD/DETAILED sampling is .1/1.'
      : 'Actual verified-TLS MySQL prepared rows, repeated named binds and native bigint text precision in four isolated profiles. Tracked checkouts, pending acquisitions and observer/cleanup failures are checked. Actual SDK exports exclude connection data and bindings.',
    limitations:
      'Fixed read-only SELECT corpus. The native baseline matches explicit reset, UTF8/UTC/sql_mode policy and prepared result streaming but omits framework capture, bind compilation, fingerprinting, admission, cancellation and lifecycle policy. The native driver has no stable public pool total/idle/queue counters; none are invented. No transaction, write outcome, all-driver normalization, server CPU, dedicated-runner budget, five repetitions or one-hour soak acceptance.',
  },
  args,
);

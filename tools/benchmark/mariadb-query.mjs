// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureComparison } from './pure-comparison.mjs';
import { mariadbQueryConnection } from './mariadb-query-workload.mjs';
import { mariadbQueryWindowOperations } from './mariadb-query-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, mariadbQueryWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'MariaDB offers require one completed prepared query');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);

assert.equal(
  process.env.ARKENIVA_MARIADB_DISPOSABLE,
  '1',
  'Use only the explicitly owned disposable MariaDB fixture',
);
const fixture = {
  url: process.env.ARKENIVA_MARIADB_URL,
  marker: "owned-mariadb-private-value-π ' ; --",
  exact: '9007199254740993',
};
const url = mariadbQueryConnection(fixture);
if (checkedWindow) fixture.checkedWindow = true;
await runPureComparison(
  {
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    sustainedOperations: mariadbQueryWindowOperations,
    ...(checkedWindow
      ? {
          superviseProcessTree: true,
          resourceProfile: 'sustained',
          profileTimeoutMs: plan.measured ? 300000 : 30000,
        }
      : {}),
    scenarioId: 'mariadb-native-prepared-query-comparison',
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
    worker: new URL('./mariadb-query-worker.mjs', import.meta.url),
    inputs: {
      nativeBackend: 'mariadb@3.5.4',
      operation: 'queryOne',
      poolMax: 2,
      samplesPerOperation: checkedWindow ? plan.rate * plan.steadySeconds : 100,
      warmupIterations: checkedWindow ? plan.rate * plan.warmupSeconds : 20,
      concurrency: 1,
    },
    observationCoverage: checkedWindow
      ? 'Every fixed offer awaits an actual verified-TLS MariaDB prepared query and checks exact rows, repeated Unicode bindings and native bigint values. Bounded numeric completions reconcile with each validated offer; public pool counters require no active connections or queued tasks and all connections idle. Complete supervised worker retirement is mandatory; STANDARD/DETAILED sampling is .1/1.'
      : 'Actual verified-TLS MariaDB prepared rows, repeated named binds and exact native bigint values in four isolated profiles. Public native pool counters verify idle/drained checkouts and zero queued tasks. Actual SDK exports exclude connection data and bindings.',
    limitations:
      'Fixed read-only SELECT corpus. Native baseline matches reset, UTF8/UTC/sql_mode policy, prepared result streaming and statement close but omits framework capture, bind compilation, fingerprinting, admission, cancellation and lifecycle policy. MariaDB bigint semantics are preserved independently of MySQL text results. No transaction, write outcome, server CPU, dedicated-runner budget, five repetitions or one-hour soak acceptance.',
  },
  args,
);

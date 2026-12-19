// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { headerWindowOperations } from './http-security-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { runPureComparison } from './pure-comparison.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, headerWindowOperations) : undefined;
if (plan) {
  assert.equal(plan.batchSize, 1, 'Header offers require one completed response');
  assert.equal(
    process.env.ARKENIVA_HTTP_SECURITY_BENCHMARK_DISPOSABLE,
    '1',
    'Checked header windows require an explicitly disposable runner',
  );
}
const marker = 'owned-header-response-value';
await runPureComparison(
  {
    scenarioId: 'http-security-headers-comparison',
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    sustainedOperations: headerWindowOperations,
    ...(checkedWindow
      ? {
          superviseProcessTree: true,
          resourceProfile: 'sustained',
          profileTimeoutMs: plan.measured ? 300000 : 30000,
          verifyCompletion(records) {
            assert.equal(records.length, 4);
            for (const row of records) {
              assert.equal(
                row.completion.checkedHeaderResponses,
                plan.rate * (plan.warmupSeconds + plan.steadySeconds),
              );
              assert.equal(row.completion.rejectedRequests, 0);
              assert.equal(row.completion.physicalSocketsClosed, true);
            }
          },
        }
      : {}),
    fixture: {
      marker,
      ...(checkedWindow
        ? {
            checkedWindow: true,
            maxHeaderRequests: 1 + plan.rate * (plan.warmupSeconds + plan.steadySeconds),
          }
        : {}),
    },
    privacyValues: [marker],
    privacyField: 'inputOccurrences',
    worker: new URL('./http-security-worker.mjs', import.meta.url),
    inputs: {
      operations: ['headers'],
      nativeBackend: 'Fastify and native Helmet onSend',
      responsesPerProfile: checkedWindow
        ? 3 + plan.rate * (plan.warmupSeconds + plan.steadySeconds)
        : 3,
      samplesPerOperation: checkedWindow ? plan.rate * plan.steadySeconds : 100,
      warmupIterations: checkedWindow ? plan.rate * plan.warmupSeconds : 20,
      concurrency: 1,
    },
    observationCoverage: checkedWindow
      ? 'Every fixed offer consumes an actual loopback HTTP response and checks the full CSP, HSTS, nosniff and referrer policy plus exact response contents, then awaits physical client socket closure. Actual success and failure route-handler counters reconcile with callbacks and the original three-response preflight before the final report. No receipt or response-body list is retained. STANDARD/DETAILED sampling is .1/1.'
      : 'Actual loopback HTTP success,404 and500 responses retain CSP,HSTS,nosniff and referrer policy; real SDK exports exclude response contents.',
    limitations:
      'Header-only comparison with CSRF disabled; test-only CSRF dependencies reject every storage and authorization call. No CSRF, durable-store, TLS handshake or distributed-policy performance claim. Native baseline omits framework routing validation, lifecycle, logging and request context. Whole child resources include the local client and server. No dedicated-runner budget, release acceptance, five repetitions or one-hour soak claim.',
  },
  args,
);

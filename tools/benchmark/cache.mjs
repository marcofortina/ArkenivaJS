// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { runPureComparison } from './pure-comparison.mjs';
import { cacheConnection } from './cache-workload.mjs';
import { cacheWindowOperations } from './cache-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, cacheWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'Cache offers require one completed Redis roundtrip');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use a declared cache comparison mode with a fresh absolute external report directory',
);

assert.equal(
  process.env.ARKENIVA_REDIS_DISPOSABLE,
  '1',
  'Use only an explicitly owned disposable Redis fixture',
);
assert.ok(process.env.ARKENIVA_REDIS_URL, 'The private Redis fixture environment is required');
const fixture = {
  url: process.env.ARKENIVA_REDIS_URL,
  namespace: 'cache-comparison:' + randomBytes(16).toString('hex') + ':',
  marker: 'owned-cache-private-value',
};
const { url } = cacheConnection(fixture);
await runPureComparison({
  scenarioId: 'cache-native-redis-comparison',
  observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
  sustainedOperations: cacheWindowOperations,
  ...(checkedWindow
    ? {
        superviseProcessTree: true,
        resourceProfile: 'sustained',
        profileTimeoutMs: plan.measured ? 300000 : 30000,
      }
    : {}),
  fixture: checkedWindow ? { ...fixture, checkedWindow: true } : fixture,
  privacyValues: [
    ...Object.values(fixture),
    decodeURIComponent(url.password),
    decodeURIComponent(url.username),
    url.searchParams.get('sslca'),
    '127.0.0.1',
    'localhost',
  ],
  privacyField: 'inputOccurrences',
  worker: new URL('./cache-worker.mjs', import.meta.url),
  inputs: {
    operations: ['roundtrip'],
    nativeBackend: 'redis@6.3.0 with Ajv envelope validation',
    commandsPerRoundtrip: 3,
    samplesPerOperation: checkedWindow ? null : 100,
    warmupIterations: checkedWindow ? null : 20,
    concurrency: 1,
  },
  observationCoverage: checkedWindow
    ? 'Every offer awaits the existing acknowledged verified-TLS Redis set/get/delete roundtrip, including exact decoded-value and delete-result checks. Callback completion and explicit result validation reconcile; all four owned key slots must be independently read back as absent before completion. STANDARD/DETAILED sampling is .1/1; no private result corpus accumulates.'
    : 'Real verified-TLS Redis storage, exact versioned JSON, finite TTL, actual expiry and deletion results, corrupt-state rejection and export privacy in four isolated profiles.',
  limitations: checkedWindow
    ? 'The roundtrip uses a fixed valid versioned JSON envelope with real Redis persistence and the original 30-second TTL. Native Redis/Ajv omits wrapper recursive traversal, capture, admission and lifecycle policy. Whole worker/supervised lifecycle resources exclude Redis server CPU/memory and external fixture setup. No tenant-scope, multi-pod, complete policy/resource equivalence, calibrated capacity/overhead, repeated campaign, soak or release claim.'
    : 'Synthetic valid JSON corpus; native baseline validates the envelope but omits framework recursive traversal bounds, capture, admission and lifecycle policy. Direct raw reads inspect actual stored state outside sampling. Roundtrip latency covers acknowledged set,get,delete together. No verified tenant scope, multi-pod workload, backend CPU, dedicated-runner budget, five repetitions or one-hour soak acceptance.',
});

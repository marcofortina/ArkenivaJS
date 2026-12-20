// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { runPureComparison } from './pure-comparison.mjs';
import { redisConnection, nativeRedis, redisKeys } from './redis-workload.mjs';
import { redisWindowOperations, redisWindowKeys } from './redis-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, redisWindowOperations) : undefined;
if (plan) {
  assert.equal(plan.batchSize, 1, 'Redis offers require one complete portable command roundtrip');
  assert.equal(
    process.env.ARKENIVA_REDIS_BENCHMARK_DISPOSABLE,
    '1',
    'Checked Redis windows require an explicitly disposable runner',
  );
}
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);
assert.equal(
  process.env.ARKENIVA_REDIS_DISPOSABLE,
  '1',
  'Use only an explicitly owned disposable Redis fixture',
);
assert.ok(process.env.ARKENIVA_REDIS_URL, 'The private Redis fixture environment is required');
const fixture = {
    url: process.env.ARKENIVA_REDIS_URL,
    namespace: 'redis-comparison:' + randomBytes(16).toString('hex') + ':',
    marker: 'owned-redis-private-value',
    ...(checkedWindow ? { checkedWindow: true } : {}),
  },
  { url } = redisConnection(fixture),
  names = [...redisKeys, ...(checkedWindow ? redisWindowKeys : [])];
let owned = false;
async function inspectOwnedKeys(cleanup = false) {
  const inspection = await nativeRedis(fixture);
  try {
    const physical = names.map((name) => inspection.physical(fixture.namespace + name));
    if (cleanup) await inspection.inspect().del(physical);
    for (const key of physical)
      assert.ok(
        (await inspection.inspect().get(key)) === null,
        'An owned Redis comparison key remains',
      );
  } finally {
    // Close the raw probe without deleting keys whose ownership may not yet be established.
    if (inspection.inspect().isOpen) await inspection.inspect().close();
  }
}
if (checkedWindow) {
  await inspectOwnedKeys();
  owned = true;
}
try {
  await runPureComparison(
    {
      scenarioId: checkedWindow
        ? 'redis-native-ephemeral-portable-roundtrip'
        : 'redis-native-portable-operation-comparison',
      observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
      sustainedOperations: redisWindowOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion() {
              await inspectOwnedKeys();
              owned = false;
            },
          }
        : {}),
      fixture,
      privacyValues: [
        ...Object.values(fixture).filter((value) => typeof value === 'string'),
        decodeURIComponent(url.username),
        decodeURIComponent(url.password),
        url.searchParams.get('sslca'),
        'localhost',
        '127.0.0.1',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./redis-worker.mjs', import.meta.url),
      inputs: {
        operations: ['get', 'set', 'increment', 'del', 'publish'],
        nativeBackend: 'redis@6.3.0 with verified TLS',
        commandsPerRoundtrip: 4,
        samplesPerOperation: checkedWindow ? plan.rate * plan.steadySeconds : 100,
        warmupIterations: checkedWindow ? plan.rate * plan.warmupSeconds : 20,
        concurrency: 1,
        ...(checkedWindow
          ? {
              measuredOperation: 'roundtrip-ephemeral-keys',
              ephemeralKeysPerRoundtrip: 2,
              entryTtlMs: 30000,
            }
          : {}),
      },
      observationCoverage: checkedWindow
        ? 'Every fixed offer awaits four actual portable acknowledgments: SET with the original 30-second entry TTL, exact GET, fresh-key INCRBY yielding one and DEL of both ephemeral keys yielding two. Two separate private window keys avoid extending, renewing or resetting the legacy preflight counter TTL. Native completion probes verify both keys absent; the parent independently checks all six owned keys after all workers retire and before final reporting. Original UTF8/BOM, NX, TTL/expiry, counter and PubSub controls remain untimed. STANDARD/DETAILED sampling is .1/1.'
        : 'Actual UTF8/BOM data, NX outcomes, native TTL/expiry, counter state, deletion counts and observed subscriber message in four isolated profiles; real SDK exports exclude values, keys and credentials.',
      limitations:
        'Small valid corpus and safe counter operands only. Native baseline omits wrapper Lua byte/UTF8/integer guards, admission, cancellation and lifecycle policy. Roundtrip timing covers acknowledged set,get,increment,delete together; control reads and subscriber setup are outside sampling. The checked scenario uses two ephemeral keys and does not claim cumulative-counter equivalence with the legacy smoke. Whole worker resources exclude parent probes and Redis server CPU; separate coordinator observations cover their declared lifecycle aggregate and exclude initial/final native probes and the Redis server. PubSub is ephemeral, with no durable processing acknowledgment. No complete policy/resource parity, calibrated budget, five repetitions or one-hour soak acceptance.',
    },
    args,
  );
  if (!checkedWindow) await inspectOwnedKeys();
  await writeFile(
    resolve(plan?.output ?? args[1], 'protocol-observation.json'),
    JSON.stringify({ ownedKeysRemaining: 0, releaseGate: false }, null, 2) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
} finally {
  if (owned) await inspectOwnedKeys(true);
}

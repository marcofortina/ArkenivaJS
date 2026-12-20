// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdir, realpath, writeFile } from 'node:fs/promises';
import { resolve, dirname, basename, sep, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cpus, arch, platform, release, totalmem } from 'node:os';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { subscriptionFailure } from './graphql-subscription-evidence.mjs';
import {
  sharedFixtureConfiguration,
  sharedMetadata,
  sharedProfiles,
  sharedLoadPlan,
} from './graphql-subscription-shared-policy.mjs';
import { startSharedSubscriptionFixture } from './graphql-subscription-shared-fixture.mjs';
import {
  captureSharedArtifacts,
  saveSharedReport,
} from './graphql-subscription-shared-evidence.mjs';

const sourceNames = [
  'graphql-subscription-shared.mjs',
  'fixture-admission.mjs',
  'graphql-subscription-shared-policy.mjs',
  'graphql-subscription-shared-fixture.mjs',
  'graphql-subscription-shared-server.mjs',
  'graphql-subscription-shared-pod.mjs',
  'graphql-subscription-shared-workload.mjs',
  'graphql-subscription-shared-worker.mjs',
  'graphql-subscription-shared-evidence.mjs',
  'graphql-subscription-workload.mjs',
  'graphql-subscription-evidence.mjs',
  'graphql-sustained.mjs',
  'graphql-sustained-fixture.mjs',
  'graphql-sustained-policy.mjs',
  'sql-query-workload.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'http-analysis.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
  '../../examples/graphql/src/shared-counter.ts',
  '../../examples/graphql/dist/shared-counter.js',
  '../../packages/messaging/test/fixtures/network-proxy.ts',
  '../../packages/messaging/dist-test/fixtures/network-proxy.js',
  '../../scripts/file-capture.mjs',
];
async function sources() {
  const result = {};
  for (const name of sourceNames) {
    const file = new URL(name, import.meta.url),
      captured = await captureFile(file, 1048576, 'Unsafe shared benchmark source');
    try {
      const key = fileURLToPath(file).slice(
        fileURLToPath(new URL('../../', import.meta.url)).length,
      );
      result[key] = createHash('sha256').update(captured.bytes).digest('hex');
    } finally {
      captured.bytes.fill(0);
    }
  }
  return result;
}
assert.deepEqual(process.argv.slice(2, 4), ['--verify', '--output']);
assert.ok([5, 7].includes(process.argv.length));
if (process.argv.length === 7) {
  assert.equal(process.argv[5], '--connections');
  assert.ok(['4', '100'].includes(process.argv[6]));
}
const plan = sharedLoadPlan(process.argv.length === 7 ? Number(process.argv[6]) : undefined);
const configuration = sharedFixtureConfiguration(process.env),
  root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  requested = process.argv[4];
assert.equal(requested, resolve(requested));
const directory = join(await realpath(dirname(requested)), basename(requested));
assert.ok(directory !== root && !directory.startsWith(root + sep));
const sourceFilesSha256 = await sources(),
  require = createRequire(import.meta.url),
  versions = Object.fromEntries(
    ['fastify', '@fastify/rate-limit', 'mercurius', 'graphql', 'ws', 'nats'].map((name) => [
      name,
      require(name + '/package.json').version,
    ]),
  );
const metadata = sharedMetadata({
  gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
  workingTreeDirty: !!execFileSync('git', ['status', '--porcelain'], {
    cwd: root,
    encoding: 'utf8',
  }).trim(),
  sourceFilesSha256,
  nodeVersion: process.version,
  hardware: {
    platform: platform(),
    arch: arch(),
    kernel: release(),
    logicalCpus: cpus().length,
    totalMemoryBytes: totalmem(),
    quotas: null,
  },
  environmentVersions: {
    node: process.version,
    openssl: process.versions.openssl,
    brokerServerVersion: null,
    ...versions,
  },
  loadProfile: {
    kind: 'finite functional shared delivery',
    connections: plan.connections,
    connectionsPerPod: plan.connectionsPerPod,
    maximumApplicationPods: plan.applicationPods,
    sourceCapacityPerPod: plan.sourceCapacityPerPod,
    sourceQueueCapacity: 4,
    idleMilliseconds: plan.idleMilliseconds,
  },
  startedAt: new Date().toISOString(),
  mode: 'FOUR_PROFILES',
});
await mkdir(directory, { mode: 0o700 });
const profiles = [],
  cleanupErrors = [];
let fixture,
  failure,
  stage = 'fixture';
const save = (path, value) =>
  writeFile(path, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
try {
  fixture = await startSharedSubscriptionFixture(configuration);
  for (const mode of sharedProfiles) {
    stage = mode;
    const output = join(directory, mode);
    await mkdir(output, { mode: 0o700 });
    const current = { ...metadata, mode, startedAt: new Date().toISOString() };
    await save(join(output, 'profile-start.json'), current);
    let observed, collector, profileFailure;
    await fixture.begin(output);
    const profileFixture = await fixture.fresh();
    try {
      observed = await runSupervisedWorker(
        new URL('./graphql-subscription-shared-worker.mjs', import.meta.url),
        {
          fixture: profileFixture,
          mode,
          directory: output,
          endpoint: fixture.endpoint,
          metadata: current,
          connections: plan.connections,
        },
        { timeoutMs: 110000, sampleIntervalMs: 50, trustAnchorFile: configuration.caFile },
      );
    } catch (error) {
      profileFailure = subscriptionFailure(mode, error);
    } finally {
      try {
        collector = await fixture.end();
      } catch (error) {
        profileFailure ??= subscriptionFailure(mode + '-collector', error);
      }
    }
    let result;
    try {
      const observationFile = await captureFile(
        join(output, 'observations.json'),
        1048576,
        'Unsafe shared worker observations',
      );
      try {
        result = JSON.parse(observationFile.bytes.toString('utf8'));
      } finally {
        observationFile.bytes.fill(0);
      }
    } catch (error) {
      profileFailure ??= subscriptionFailure(mode + '-observations', error);
    }
    try {
      assert.equal(observed?.message?.ok, true);
      assert.equal(result.verified, true);
      assert.equal(observed.resource.allChildrenWaited, true);
      assert.equal(observed.resource.remainingOwnedProcesses, 0);
      assert.equal(collector.failures, 0);
      if (['STANDARD', 'DETAILED'].includes(mode)) {
        assert.ok(collector.metricNames.length > 0);
        if (mode === 'DETAILED') assert.ok(collector.spans > 0);
      } else assert.equal(collector.receivedBodies, 0);
    } catch (error) {
      profileFailure ??= subscriptionFailure(mode + '-acceptance', error);
    }
    const profile = sharedMetadata(current, {
      status: profileFailure ? 'PARTIAL_UNVERIFIED' : 'FUNCTIONAL_PROBE',
      timed: result?.timed === true,
      sampleCount: result?.sampleCount ?? 0,
      result: result ?? null,
      supervisorResource: observed?.resource ?? null,
      collector: collector ?? null,
      failure: profileFailure ?? null,
    });
    profiles.push(profile);
    await save(join(output, 'profile-observations.json'), profile);
    if (profileFailure)
      throw Object.assign(new Error('Shared profile failed'), { code: profileFailure.code });
  }
} catch (error) {
  failure = subscriptionFailure(stage, error);
} finally {
  try {
    await fixture?.close();
  } catch (error) {
    cleanupErrors.push(subscriptionFailure('fixture-cleanup', error));
  }
}
try {
  assert.deepEqual(
    await sources(),
    sourceFilesSha256,
    'Shared benchmark source changed during execution',
  );
} catch (error) {
  failure ??= subscriptionFailure('source-recheck', error);
}
let artifacts;
try {
  artifacts = await captureSharedArtifacts(directory, metadata, fixture?.privateValues ?? []);
} catch (error) {
  failure ??= subscriptionFailure('artifact-capture', error);
}
const report = await saveSharedReport(
  directory,
  metadata,
  {
    status: failure || cleanupErrors.length ? 'PARTIAL_UNVERIFIED' : 'FUNCTIONAL_PROBE',
    timed: profiles.some((profile) => profile.timed),
    verified: !failure && !cleanupErrors.length,
    profiles,
    artifacts: artifacts ?? null,
    failure: failure ?? null,
    cleanupErrors,
    sampleCount: profiles.reduce((sum, profile) => sum + profile.sampleCount, 0),
    ownedFixtureCleanupComplete: cleanupErrors.length === 0,
  },
  fixture?.privateValues ?? [],
);
assert.equal(
  report.verified,
  true,
  'Shared NATS verification failed; private observations remain unverified',
);
console.log(
  JSON.stringify({
    status: 'PASS',
    profiles: profiles.length,
    sampleCount: report.sampleCount,
    measured: false,
    releaseGate: false,
  }),
);

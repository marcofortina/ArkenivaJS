// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, realpath, writeFile, lstat } from 'node:fs/promises';
import { arch, cpus, platform, release } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import {
  startRoutingSustainedFixture,
  assertRoutingPrivacy,
} from './routing-sustained-fixture.mjs';
import { routingScalePrivateValues } from './routing-scale-corpus.mjs';
import { lookupBatchSize, lookupSamples, lookupWarmupSamples } from './routing-lookup-policy.mjs';

const sourceNames = [
  'routing-lookup.mjs',
  'routing-lookup-worker.mjs',
  'routing-lookup-fixture.mjs',
  'routing-lookup-policy.mjs',
  'routing-scale-corpus.mjs',
  'routing-scale-policy.mjs',
  'routing-workload.mjs',
  'routing-sustained-policy.mjs',
  'routing-sustained-fixture.mjs',
  'http-analysis.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
  '../../scripts/file-capture.mjs',
];
async function sources() {
  const files = {};
  for (const name of sourceNames) {
    const url = new URL(name, import.meta.url),
      held = await captureFile(url, 1048576, 'Unsafe lookup benchmark source');
    try {
      files[name.startsWith('../') ? 'scripts/file-capture.mjs' : 'tools/benchmark/' + name] =
        createHash('sha256').update(held.bytes).digest('hex');
    } finally {
      held.bytes.fill(0);
    }
  }
  return files;
}
async function version(name) {
  let directory = dirname(fileURLToPath(import.meta.resolve(name)));
  for (let depth = 0; depth < 8; depth++, directory = dirname(directory)) {
    const path = join(directory, 'package.json');
    if (!(await lstat(path).catch(() => null))?.isFile()) continue;
    const held = await captureFile(pathToFileURL(path), 65536, 'Unsafe dependency metadata');
    try {
      const value = JSON.parse(held.bytes.toString('utf8'));
      if (value.name === name) return value.version;
    } finally {
      held.bytes.fill(0);
    }
  }
  throw new Error('The actual lookup dependency version is unavailable');
}

assert.ok(['--sample', '--sample-individual'].includes(process.argv[2]));
assert.equal(process.argv[3], '--output');
assert.equal(process.argv.length, 5);
assert.equal(process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE, '1');
const lookupsPerBatch = process.argv[2] === '--sample-individual' ? 1 : lookupBatchSize;
const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  requested = process.argv[4];
assert.equal(requested, resolve(requested), 'Use an absolute normalized evidence directory');
const parent = await realpath(dirname(requested)),
  output = join(parent, basename(requested));
assert.ok(output !== root && !output.startsWith(root + sep), 'Evidence must remain outside source');
const sourceFilesSha256 = await sources(),
  environmentVersions = {};
for (const name of [
  'tinybench',
  'fastify',
  'jose',
  '@arkenivajs/core',
  '@arkenivajs/security',
  '@arkenivajs/tenant-routing',
])
  environmentVersions[name] = await version(name);
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const metadata = {
  scenarioId: 'tenant-routing-authenticated-metadata-lookup',
  classification: 'BOUNDED_MICROBENCHMARK',
  measured: false,
  timed: false,
  releaseGate: false,
  runIterationCount: 1,
  startedAt: new Date().toISOString(),
  gitSha: git('rev-parse', 'HEAD'),
  gitTree: git('rev-parse', 'HEAD^{tree}'),
  workingTreeDirty: git('status', '--porcelain').length > 0,
  sourceFilesSha256,
  nodeVersion: process.version,
  environmentVersions,
  hardware: {
    cpuModel: cpus()[0]?.model ?? null,
    logicalCpus: cpus().length,
    architecture: arch(),
    platform: platform(),
    kernel: release(),
  },
  runner: {
    affinity: null,
    cpuQuota: null,
    memoryQuota: null,
    virtualization: null,
    noiseGuarantee: null,
  },
  loadProfile: {
    kind:
      lookupsPerBatch === 1
        ? 'finite-synchronous-individual-lookups'
        : 'finite-synchronous-lookup-batches',
    bindings: [1, 100, 10000],
    samplesPerOperation: lookupSamples,
    warmupSamplesPerOperation: lookupWarmupSamples,
    lookupsPerBatch,
    concurrency: 1,
    seed: 137,
    repetitions: 1,
    sdkEnabled: false,
  },
};
await mkdir(output, { mode: 0o700 });
const observations = [];
let authority, failure;
const save = async (name, value) => {
  if (authority) assertRoutingPrivacy(value, routingScalePrivateValues(authority.fixture));
  const bytes = Buffer.from(JSON.stringify(value, null, 2) + '\n');
  assert.ok(bytes.length <= 1048576, 'Lookup evidence exceeds its finite bound');
  await writeFile(join(output, name), bytes, { flag: 'wx', mode: 0o600 });
};
try {
  authority = await startRoutingSustainedFixture();
  const deadline = AbortSignal.timeout(180000);
  for (const bindings of metadata.loadProfile.bindings) {
    const observed = await runSupervisedWorker(
      new URL('./routing-lookup-worker.mjs', import.meta.url),
      { bindings, fixture: authority.fixture, nodeVersion: process.version, lookupsPerBatch },
      { timeoutMs: 55000, signal: deadline },
    );
    assert.equal(observed.message?.ok, true, 'Lookup child did not return safe observations');
    const row = {
      ...observed.message.result,
      processTreeResource: observed.resource,
      status: 'UNVERIFIED',
    };
    observations.push(row);
    await save('bindings-' + bindings + '.json', { ...metadata, ...row });
    assert.equal(row.accepted, true, 'Lookup child failed; partial observations remain unverified');
    assert.equal(row.rows.length, 4);
    assert.deepEqual(row.rows.map((item) => item.mode + ':' + item.operation).sort(), [
      'BASELINE:hit',
      'BASELINE:miss',
      'FRAMEWORK:hit',
      'FRAMEWORK:miss',
    ]);
    assert.equal(row.processTreeResource.allChildrenWaited, true);
    assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
    assert.equal(row.processTreeResource.rssReadQuality.inaccessibleReads, 0);
    assert.equal(row.processTreeResource.rssReadQuality.allObservedReadsAccessible, true);
    assert.equal(row.processTreeResource.descendantDiscoveryQuality.inaccessibleReads, 0);
    assert.equal(row.processTreeResource.descendantDiscoveryQuality.traversalLimitExceeded, false);
  }
  assert.equal(new Set(observations.map((row) => row.workerPid)).size, 3);
} catch (error) {
  failure = error;
} finally {
  try {
    await authority?.close();
    if (authority)
      for (const name of ['privateKeyFile', 'certificateFile'])
        assert.equal(
          await lstat(authority.fixture[name]).catch((error) => {
            if (error.code !== 'ENOENT') throw error;
            return null;
          }),
          null,
          'Owned lookup trust material remains',
        );
  } catch (error) {
    failure ??= error;
  }
}
try {
  assert.deepEqual(await sources(), sourceFilesSha256, 'Lookup source changed during sampling');
} catch (error) {
  failure ??= error;
}
const sampleCount = observations.reduce(
  (sum, item) => sum + item.rows.reduce((count, row) => count + row.sampleCount, 0),
  0,
);
if (failure) {
  await save('failure.json', {
    ...metadata,
    status: 'PARTIAL_UNVERIFIED',
    measured: sampleCount > 0,
    timed: sampleCount > 0,
    sampleCount,
    completedBindings: observations.map((row) => ({
      bindings: row.bindings,
      accepted: row.accepted,
    })),
  });
  throw new Error('Lookup sampling failed; retained observations remain unverified');
}
assert.equal(sampleCount, 12 * lookupSamples);
await save('report.json', {
  ...metadata,
  status: 'BOUNDED_MICROBENCHMARK',
  measured: true,
  timed: true,
  sampleCount,
  measuredLookupCalls: sampleCount * lookupsPerBatch,
  warmupLookupCalls: 12 * lookupWarmupSamples * lookupsPerBatch,
  unmeasuredControlLookups: 12,
  observations,
  sufficientlyRepeated: false,
  variance: null,
  lookupBudgetAcceptance: false,
  ownedFixtureCleanupComplete: true,
  limitations:
    'One paired finite probe with SDK off and a shared real authentication authority per registry, not a full HTTP/security/production SDK comparison. ' +
    (lookupsPerBatch === 1
      ? 'Individual samples include one lookup and common loop/result checks; timer and harness overhead remain uncalibrated. '
      : 'Samples describe 256 synchronous lookups plus identical loop/result checks, not individual lookup latency percentiles. ') +
    'Each pair shares one application and heap; order and cache/GC effects remain. JWT verification, startup, SQL, business authorization, network and parent issuer resources are outside lookup windows. Supervised whole-process observations overlap child windows and are not additive. No calibrated overhead/0.5ms budget, per1000 memory, sustained capacity, five repetitions, one-hour soak or release acceptance.',
});
console.log(
  JSON.stringify({
    status: 'PASS',
    sampleCount,
    releaseGate: false,
    report: join(output, 'report.json'),
  }),
);

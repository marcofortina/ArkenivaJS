// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, realpath, writeFile, lstat } from 'node:fs/promises';
import { dirname, basename, resolve, sep, join } from 'node:path';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { captureFile } from '../../scripts/file-capture.mjs';
import { startupCases } from './routing-startup-policy.mjs';
import { summarizeStartupMemory } from './routing-startup-memory.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  startRoutingSustainedFixture,
  assertRoutingPrivacy,
} from './routing-sustained-fixture.mjs';
import { routingScalePrivateValues } from './routing-scale-corpus.mjs';

const sourceNames = [
  'routing-startup.mjs',
  'routing-startup-policy.mjs',
  'routing-startup-memory.mjs',
  'routing-startup-compiler.mjs',
  'routing-startup-native.mjs',
  'routing-startup-worker.mjs',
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
];
async function sources() {
  const result = {};
  for (const name of sourceNames) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe startup source',
    );
    try {
      result['tools/benchmark/' + name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  const helper = await captureFile(
    new URL('../../scripts/file-capture.mjs', import.meta.url),
    1048576,
    'Unsafe startup capture helper',
  );
  try {
    result['scripts/file-capture.mjs'] = createHash('sha256').update(helper.bytes).digest('hex');
  } finally {
    helper.bytes.fill(0);
  }
  return result;
}
async function packageVersion(name) {
  let directory = dirname(fileURLToPath(import.meta.resolve(name)));
  for (let depth = 0; depth < 8; depth++) {
    const candidate = join(directory, 'package.json');
    if ((await lstat(candidate).catch(() => null))?.isFile()) {
      const source = await captureFile(
        pathToFileURL(candidate),
        65536,
        'Unsafe routing dependency metadata',
      );
      try {
        const value = JSON.parse(source.bytes.toString('utf8'));
        if (value.name === name) return value.version;
      } finally {
        source.bytes.fill(0);
      }
    }
    directory = dirname(directory);
  }
  throw new Error('The actual routing dependency version is unavailable');
}

assert.deepEqual(
  process.argv.slice(2, 4),
  ['--verify', '--output'],
  'Use --verify --output with a fresh absolute external directory',
);
assert.equal(process.argv.length, 5);
assert.equal(
  process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE,
  '1',
  'Startup probes require a disposable runner',
);
const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  requested = process.argv[4];
assert.equal(requested, resolve(requested), 'Use an absolute normalized startup directory');
const parent = await realpath(dirname(requested)),
  output = join(parent, basename(requested));
assert.ok(
  output !== root && !output.startsWith(root + sep),
  'Startup evidence must remain outside the repository',
);
const sourceFilesSha256 = await sources(),
  metadata = {
    scenarioId: 'tenant-routing-independent-process-startup',
    classification: 'FUNCTIONAL_PROBE',
    measured: false,
    timed: false,
    mode: 'OFF_STARTUP',
    startedAt: new Date().toISOString(),
    sampleCount: 0,
    runIterationCount: 1,
    percentiles: null,
    throughput: null,
    errorRate: null,
    queueDropCount: null,
    cpuDelta: null,
    rssStatistics: null,
    measurementCoverage: {
      classification: 'functional startup campaign, one observation per case',
      resourceScope:
        'Parent authority/supervision/evidence/cleanup after TLS and token issuance; child resources separate and nonadditive',
      cpuUnit: 'microseconds',
      rssScope: 'sampled process before/peak; mean unavailable',
      unsupported: [
        'startup percentiles',
        'throughput',
        'performance error rate',
        'queue drop count',
        'framework validator phase attribution',
        'per1000 binding memory',
        'OS page-cache coldness',
      ],
    },
    gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
    workingTreeDirty:
      execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
        .length > 0,
    nodeVersion: process.version,
    sourceFilesSha256,
    hardware: {
      cpuModel: cpus()[0]?.model ?? null,
      logicalCpus: cpus().length,
      memoryBytes: totalmem(),
      architecture: arch(),
      platform: platform(),
      kernel: release(),
      cpuAffinity: null,
      governor: null,
    },
    environmentVersions: {
      node: process.version,
      openssl: process.versions.openssl,
      fastify: await packageVersion('fastify'),
      jose: await packageVersion('jose'),
      core: await packageVersion('@arkenivajs/core'),
      api: await packageVersion('@arkenivajs/api'),
      security: await packageVersion('@arkenivajs/security'),
      tenantRouting: await packageVersion('@arkenivajs/tenant-routing'),
    },
    loadProfile: {
      kind: 'one-new-process-per-startup-case',
      authorizedRequestsPerValidCase: 1,
      requestsPerInvalidCase: 0,
      telemetry: 'off',
      repetitionCount: 1,
    },
    runner: {
      type: 'local-process',
      virtualization: null,
      containerLimits: null,
      qualification:
        'External affinity/governor/virtualization/quota/noise evidence required; fresh Node process does not imply cold OS page cache',
    },
  };
await mkdir(output, { mode: 0o700 });
let authority, stop, parentResource, failure;
const observations = [];
const deadline = AbortSignal.timeout(120000);
const campaignObservations = () => ({
  timed: observations.some((row) => row.timed) || parentResource !== undefined,
  sampleCount: observations.reduce((sum, row) => sum + row.sampleCount, 0),
  authorizedResponseSampleCount: observations.reduce(
    (sum, row) => sum + row.authorizedResponseSampleCount,
    0,
  ),
  cpuDelta: parentResource?.cpuDeltaMicros ?? null,
  rssStatistics: parentResource
    ? {
        rssBeforeBytes: parentResource.memoryBytes.rssBefore,
        peakRssBytes: parentResource.memoryBytes.peakRss,
        meanRssBytes: null,
      }
    : null,
  measurementCoverage: {
    ...metadata.measurementCoverage,
    resourceScope: parentResource?.scope ?? 'not observed',
  },
});
const save = async (name, value) => {
  if (authority) assertRoutingPrivacy(value, routingScalePrivateValues(authority.fixture));
  const bytes = Buffer.from(JSON.stringify(value, null, 2) + '\n');
  assert.ok(bytes.length <= 1048576, 'Startup evidence exceeds its finite bound');
  await writeFile(join(output, name), bytes, { flag: 'wx', mode: 0o600 });
};
try {
  authority = await startRoutingSustainedFixture();
  stop = observeSessionsParent();
  for (const scenario of startupCases) {
    const startedAt = new Date().toISOString(),
      began = performance.now();
    const measured = await runSupervisedWorker(
      new URL('./routing-startup-worker.mjs', import.meta.url),
      { scenario, fixture: authority.fixture, metadata, startedAt },
      { timeoutMs: 60000, sampleIntervalMs: 20, signal: deadline },
    );
    assert.equal(measured.message?.ok, true, 'Startup child must return bounded observations');
    const row = {
      ...measured.message.result,
      supervisorCallThroughRetirementMs: performance.now() - began,
      processTreeResource: measured.resource,
      status: 'UNVERIFIED',
    };
    observations.push(row);
    await save(
      scenario.mode.toLowerCase() +
        '-' +
        scenario.snapshot +
        '-' +
        scenario.bindings +
        '-observations.json',
      row,
    );
    assert.equal(row.accepted, true, 'The startup case failed its strict controls');
    const compiler = row.routerCompilationObservation;
    assert.ok(compiler);
    assert.equal(compiler.library, 'find-my-way');
    assert.equal(compiler.version, '9.10.0');
    for (const key of ['attempted', 'compiled', 'rejected'])
      assert.ok(Number.isSafeInteger(compiler[key]) && compiler[key] >= 0);
    assert.equal(compiler.attempted, compiler.compiled + compiler.rejected);
    assert.equal(row.dataset.measuredCompiledRouteCount, compiler.compiled);
    assert.equal(row.compilerObserverRestored, true);
    if (scenario.snapshot === 'valid') {
      assert.ok(compiler.compiled > 0);
      assert.equal(compiler.rejected, 0);
    }
    assert.equal(row.processTreeResource.allChildrenWaited, true);
    assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
    assert.equal(row.processTreeResource.rssReadQuality.inaccessibleReads, 0);
    assert.equal(row.processTreeResource.rssReadQuality.allObservedReadsAccessible, true);
    assert.equal(row.processTreeResource.descendantDiscoveryQuality.inaccessibleReads, 0);
    assert.equal(row.processTreeResource.descendantDiscoveryQuality.traversalLimitExceeded, false);
  }
  assert.equal(
    new Set(observations.map((row) => row.workerPid)).size,
    startupCases.length,
    'Each startup requires a new physical Node process',
  );
  assert.equal(authority.observations().jwks, 6);
  assert.equal(authority.observations().unknown, 0);
  for (const mode of ['BASELINE', 'FRAMEWORK']) {
    const valid = observations.filter(
      (row) => row.mode === mode && row.scenario.snapshot === 'valid',
    );
    assert.equal(valid.length, 3);
    assert.equal(new Set(valid.map((row) => row.dataset.measuredCompiledRouteCount)).size, 1);
  }
} catch (error) {
  failure = error;
} finally {
  try {
    await authority?.close();
    if (authority)
      for (const name of ['privateKeyFile', 'certificateFile']) {
        const remaining = await lstat(authority.fixture[name]).catch((error) => {
          if (error.code !== 'ENOENT') throw error;
          return null;
        });
        assert.equal(remaining, null, 'Owned startup trust material was not retired');
      }
  } catch (error) {
    failure ??= error;
  }
  if (stop) {
    const resource = await stop.finishAsync();
    delete resource.postgresServerResources;
    parentResource = {
      ...resource,
      scope:
        'Whole parent campaign after TLS and signed-token setup; authority service, supervision, observation writes and cleanup; excludes child processes and is not additive to a single startup',
      limitations:
        'No per-case parent attribution, dedicated-host/noise or complete resource-parity claim',
    };
  }
}
try {
  assert.deepEqual(
    await sources(),
    sourceFilesSha256,
    'Startup source changed during the campaign',
  );
} catch (error) {
  failure ??= error;
}
if (failure) {
  await save('failure.json', {
    ...metadata,
    ...campaignObservations(),
    status: 'PARTIAL_UNVERIFIED',
    releaseGate: false,
    completedCases: observations.map((row) => ({ scenario: row.scenario, accepted: row.accepted })),
    parentResource: parentResource ?? null,
  });
  throw new Error('Startup verification failed; retained observations remain unverified');
}
await save('report.json', {
  ...metadata,
  ...campaignObservations(),
  startedAt: metadata.startedAt,
  mode: 'OFF_STARTUP',
  observations,
  status: 'FUNCTIONAL_PROBE',
  sampleCount: observations.reduce((sum, row) => sum + row.sampleCount, 0),
  authorizedResponseSampleCount: observations.reduce(
    (sum, row) => sum + row.authorizedResponseSampleCount,
    0,
  ),
  runIterationCount: 1,
  validStartupCases: 6,
  invalidRejectedBeforeListenCases: 3,
  independentNodeProcesses: observations.length,
  repetitions: 1,
  sufficientlyRepeated: false,
  releaseGate: false,
  parentResource,
  observedActivationMemory: summarizeStartupMemory(observations),
  ownedFixtureCleanupComplete: true,
  unsupported: {
    osPageCacheCold: null,
    measuredCompiledRouteCount: null,
    memoryOverheadPer1000Bindings: null,
    startupVariance: null,
    productionColdStart: null,
  },
  limitations:
    'One functional startup observation percase with SDK off, not cold OS/page-cache or production-pod startup, calibrated budget, variance/regression/release acceptance. Dependency import, dataset construction and configuration are separate from public app.start→READY or native Fastify.listen→address and first signed HTTPS response. Complete supervisor lifetime includes interpreter/bridge/IPC/retirement and is not additive to child phase windows. Parent issuer/TLS/token setup is outside child startup and parent observation. Native tests only trusted valid fixtures; no copied invalid-registry validator or native fail-closed policy equivalence. Registry operation count is not an observed compiled-route count. Five full repetitions/hour soak remain separate owner-deferred work.',
});
console.log(
  JSON.stringify({
    status: 'PASS',
    cases: observations.length,
    releaseGate: false,
    report: join(output, 'report.json'),
  }),
);

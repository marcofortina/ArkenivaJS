// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, realpath, writeFile, lstat } from 'node:fs/promises';
import { dirname, basename, resolve, sep, join } from 'node:path';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runOrder } from './http-analysis.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import { createRoutingPrivateWriter } from './routing-sustained-policy.mjs';
import { routingScalePlan } from './routing-scale-policy.mjs';
import { routingScalePrivateValues } from './routing-scale-corpus.mjs';
import {
  startRoutingSustainedFixture,
  assertRoutingPrivacy,
} from './routing-sustained-fixture.mjs';

const sourceNames = [
  'routing-scale.mjs',
  'fixture-admission.mjs',
  'routing-scale-worker.mjs',
  'routing-scale-policy.mjs',
  'routing-scale-corpus.mjs',
  'routing-scale-native.mjs',
  'routing-scale-workload.mjs',
  'routing-sustained-policy.mjs',
  'routing-sustained-fixture.mjs',
  'routing-workload.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'http-analysis.mjs',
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
      'Unsafe routing measurement source',
    );
    try {
      result['tools/benchmark/' + name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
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

const plan = routingScalePlan(process.argv.slice(2));
if (plan.kind !== 'verify')
  assert.equal(
    process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE,
    '1',
    'Routing measurements require an explicitly disposable runner',
  );
const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  requested = resolve(plan.output);
assert.equal(requested, plan.output, 'Use an absolute normalized routing report directory');
const parent = await realpath(dirname(requested)),
  output = join(parent, basename(requested));
assert.ok(
  output !== root && !output.startsWith(root + sep),
  'Routing evidence must remain outside the repository',
);
const sourceFilesSha256 = await sources(),
  gitSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
  workingTreeDirty =
    execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim().length >
    0,
  environmentVersions = {
    node: process.version,
    openssl: process.versions.openssl,
    fastify: await packageVersion('fastify'),
    '@fastify/rate-limit': await packageVersion('@fastify/rate-limit'),
    jose: await packageVersion('jose'),
    canonicalize: await packageVersion('canonicalize'),
    tenantRouting: await packageVersion('@arkenivajs/tenant-routing'),
  },
  metadata = {
    scenarioId: 'tenant-routing-scale-' + plan.bindings + '-local-dispatch',
    registryBindings: plan.bindings,
    gitSha,
    workingTreeDirty,
    nodeVersion: process.version,
    sourceFilesSha256,
    environmentVersions,
    classification: plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: plan.kind === 'measure',
    timed: false,
    releaseGate: false,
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
    runner: {
      type: 'local-process',
      virtualization: null,
      containerLimits: null,
      qualification:
        'Virtualization, host noise, affinity/governor and container quotas require external runner evidence; unavailable here, not assumed dedicated',
    },
  };
await mkdir(output, { mode: 0o700 });
let authority,
  collector,
  activeMode,
  collectorWriter,
  collectorCounts,
  collectorFailure = false,
  stopParent,
  parentResource,
  failure;
const activeRequests = new Set(),
  profiles = [];
const save = async (name, value) => {
  if (authority) assertRoutingPrivacy(value, routingScalePrivateValues(authority.fixture));
  await writeFile(join(output, name), JSON.stringify(value, null, 2) + '\n', {
    flag: 'wx',
    mode: 0o600,
  });
};
try {
  authority = await startRoutingSustainedFixture();
  collector = createServer((request, response) => {
    const task = (async () => {
      assert.ok(activeMode && collectorWriter);
      assert.equal(request.method, 'POST');
      assert.ok(['/v1/metrics', '/v1/traces'].includes(request.url));
      const chunks = [];
      let bytes = 0;
      for await (const chunk of request) {
        bytes += chunk.length;
        assert.ok(bytes <= 1048576, 'Routing SDK request exceeded its bound');
        chunks.push(chunk);
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      assertRoutingPrivacy(body, routingScalePrivateValues(authority.fixture));
      const metrics = JSON.stringify(body.resourceMetrics ?? []);
      assert.doesNotMatch(
        metrics,
        /scale-tenant-[0-9]+|private-scale-implementation/,
        'Scale tenant identities must not become metric labels',
      );
      for (const tenant of [
        authority.fixture.tenant,
        authority.fixture.otherTenant,
        authority.fixture.emptyTenant,
      ])
        assert.equal(
          metrics.includes(tenant),
          false,
          'Tenant identities must not become metric labels',
        );
      collectorWriter.append({ path: request.url, body });
      collectorCounts.bytes += bytes;
      collectorCounts[request.url === '/v1/metrics' ? 'metricBodies' : 'traceBodies']++;
      response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
    })().catch(() => {
      collectorFailure = true;
      response.writeHead(500).end('{}');
    });
    activeRequests.add(task);
    void task.finally(() => activeRequests.delete(task));
  });
  await new Promise((done, reject) => {
    collector.once('error', reject);
    collector.listen(0, '127.0.0.1', done);
  });
  const fixture = {
    ...authority.fixture,
    collectorEndpoint: 'http://127.0.0.1:' + collector.address().port,
  };
  stopParent = observeSessionsParent();
  for (const { mode } of runOrder(1, 137)) {
    activeMode = mode;
    collectorCounts = { metricBodies: 0, traceBodies: 0, bytes: 0 };
    const collectorFile = mode.toLowerCase() + '-otlp.jsonl';
    collectorWriter = await createRoutingPrivateWriter(join(output, collectorFile), 67108864);
    let result, processTreeResource, collectorArtifact;
    try {
      const measured = plan.kind === 'measure';
      const observed = await runSupervisedWorker(
        new URL('./routing-scale-worker.mjs', import.meta.url),
        {
          mode,
          plan,
          output,
          fixture,
          metadata,
          startedAt: new Date().toISOString(),
        },
        {
          profile: plan.kind === 'measure' ? 'sustained' : 'standard',
          timeoutMs: plan.kind === 'measure' ? 300000 : 60000,
          sampleIntervalMs: plan.kind === 'measure' ? 40 : 20,
        },
      );
      processTreeResource = observed.resource;
      assert.equal(
        observed.message?.ok,
        true,
        'Routing child did not return its bounded observation',
      );
      result = { ...observed.message.result, measured };
    } finally {
      await Promise.all(activeRequests);
      collectorArtifact = await collectorWriter.close();
      collectorWriter = undefined;
      activeMode = undefined;
    }
    const observation = {
      ...result,
      processTreeResource,
      collector: {
        ...collectorCounts,
        rawArtifact: { file: collectorFile, ...collectorArtifact },
        privateInputOccurrences: 0,
      },
      status: 'UNVERIFIED',
    };
    profiles.push(observation);
    await save(mode.toLowerCase() + '-observations.json', observation);
    assert.equal(
      observation.accepted,
      true,
      'Routing profile failed strict functional/load checks',
    );
    assert.equal(
      collectorFailure,
      false,
      'Routing SDK collector refused an unsafe or excessive export',
    );
    assert.equal(processTreeResource.allChildrenWaited, true);
    assert.equal(processTreeResource.remainingOwnedProcesses, 0);
    assert.equal(processTreeResource.rssReadQuality.inaccessibleReads, 0);
    assert.equal(processTreeResource.rssReadQuality.allObservedReadsAccessible, true);
    assert.equal(processTreeResource.descendantDiscoveryQuality.inaccessibleReads, 0);
    assert.equal(processTreeResource.descendantDiscoveryQuality.traversalLimitExceeded, false);
    if (['STANDARD', 'DETAILED'].includes(mode)) assert.ok(collectorCounts.metricBodies > 0);
    for (const artifact of [
      observation.warmup.rawArtifact,
      observation.steady.rawArtifact,
      ...(observation.usage.file
        ? [
            {
              file: observation.usage.file,
              bytes: observation.usage.bytes,
              sha256: observation.usage.sha256,
            },
          ]
        : []),
    ]) {
      assert.match(artifact.file, /^[a-z]+-(?:warmup|steady|usage)\.jsonl$/);
      const source = await captureFile(
        pathToFileURL(join(output, artifact.file)),
        67108864,
        'Unsafe routing raw artifact',
      );
      try {
        assert.equal(source.bytes.length, artifact.bytes);
        assert.equal(createHash('sha256').update(source.bytes).digest('hex'), artifact.sha256);
      } finally {
        source.bytes.fill(0);
      }
    }
  }
  assert.equal(authority.observations().jwks, 4);
  assert.equal(authority.observations().unknown, 0);
  assert.deepEqual(
    await sources(),
    sourceFilesSha256,
    'Routing sources changed during the campaign',
  );
} catch (error) {
  failure = error;
} finally {
  try {
    if (collectorWriter) {
      await collectorWriter.close();
      collectorWriter = undefined;
    }
    if (collector) {
      collector.closeAllConnections();
      await new Promise((done) => collector.close(done));
    }
    await authority?.close();
  } catch (error) {
    failure ??= error;
  }
  if (stopParent) {
    const value = await stopParent.finishAsync();
    delete value.postgresServerResources;
    parentResource = {
      ...value,
      scope:
        'Whole parent campaign after TLS/issuer setup: supervision, signing-authority JWKS service, raw/SDK collection and verification; not attributable to an individual child profile',
      limitations:
        'Parent resources exclude child processes and external services; no dedicated-runner/noise or complete resource parity claim',
    };
  }
}
try {
  assert.deepEqual(await sources(), sourceFilesSha256, 'Scale sources changed during cleanup');
} catch (error) {
  failure ??= error;
}
if (failure) {
  await save('failure.json', {
    ...metadata,
    status: 'PARTIAL_UNVERIFIED',
    timed: Boolean(parentResource?.elapsedMs > 0 || profiles.some((row) => row.timed)),
    releaseGate: false,
    completedProfiles: profiles.map((row) => ({ mode: row.mode, accepted: row.accepted })),
    parentResource: parentResource ?? null,
  });
  throw new Error('Routing scale comparison failed; retained observations remain unverified');
}
await save('report.json', {
  ...metadata,
  startedAt: profiles[0].startedAt,
  scenario: plan.scenario,
  registryBindings: plan.bindings,
  loadProfile: {
    offeredRps: plan.rate,
    concurrency: plan.concurrency,
    warmupSeconds: plan.warmupSeconds,
    steadySeconds: plan.measuredSeconds,
    seed: 137,
  },
  measured: plan.kind === 'measure',
  timed: Boolean(parentResource?.elapsedMs > 0 || profiles.some((row) => row.timed)),
  releaseGate: false,
  repetitions: 1,
  sufficientlyRepeated: false,
  profiles,
  sampleCount: profiles.reduce((sum, row) => sum + row.sampleCount, 0),
  runIterationCount: 1,
  parentResource,
  privateInputOccurrences: 0,
  ownedFixtureCleanupComplete: true,
  unsupported: {
    independentLookupAuthorizationSpanSummary: null,
    externalPoolPressure: null,
    memoryPer1000Bindings: null,
    independentCompiledRouteCount: null,
    coldStartVariance: null,
    independentColdStart: null,
    rollout: null,
    httpUpstream: null,
  },
  limitations:
    'One exact1/100/10000-binding fixture with one operation and the same number of distinct bound tenants. For1binding, both offered slots use its sole bound actor; a second signed actor remains unbound. Only first/last actors are exercised for larger catalogs, not every binding. The native reference uses an explicit stock Map over owned fixture entries, not framework registry validation. Actual provider loads remain1 per framework profile and0 for native. A comparison of separately recorded exact-size runs must use identical fixed load/environment; no memory-per1000/startup-variance inference from sampled traffic peaks. One fixed-catalog offered-load comparison, not calibrated policy-equivalent overhead or release acceptance. Native enforces signed identity/scopes/bindings/row checks but omits framework provenance, hostile registry validation, admission/deadline/lifecycle policy. HTTPS client/server, validation and raw recording share child resources. Additional REST reference, larger visible-capability counts, upstream, independent startup/rollout/high-concurrency matrices remain separate work. STANDARD uses samplingRatio0.1 and DETAILED1, matching the additional REST reference ordinary SDK profiles. Trace sampling does not remove metric or usage quality checks. Five full repetitions and one-hour soak remain separate. Virtualization/noise/limits require external runner evidence; unsupported values are null, not zero.',
});
console.log(
  JSON.stringify({
    status: 'PASS',
    profiles: profiles.length,
    classification: plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: plan.kind === 'measure',
    timed: Boolean(parentResource?.elapsedMs > 0 || profiles.some((row) => row.timed)),
    releaseGate: false,
    report: join(output, 'report.json'),
  }),
);

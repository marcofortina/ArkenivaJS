// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdir, realpath, readdir } from 'node:fs/promises';
import { dirname, basename, resolve, join, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { cpus, totalmem, arch, platform, release } from 'node:os';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { createRoutingPrivateWriter, routingSustainedPlan } from './routing-sustained-policy.mjs';
import {
  startRoutingUpstreamAuthority,
  assertUpstreamPrivacy,
} from './routing-upstream-fixture.mjs';
import {
  saveUpstreamEvidence,
  upstreamFailure,
  upstreamArtifactMetadata,
  closeUpstreamResources,
} from './routing-upstream-evidence.mjs';
import { upstreamModes } from './routing-upstream-workload.mjs';

const inputs = [
  'routing-upstream.mjs',
  'routing-upstream-worker.mjs',
  'routing-upstream-fixture.mjs',
  'routing-upstream-workload.mjs',
  'routing-upstream-evidence.mjs',
  'routing-sustained-policy.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'http-analysis.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
];
async function provenance(root) {
  const source = {};
  const add = async (name) => {
    const captured = await captureFile(
      pathToFileURL(join(root, name)),
      8388608,
      'Unsafe routing upstream source',
    );
    try {
      source[name] = createHash('sha256').update(captured.bytes).digest('hex');
    } finally {
      captured.bytes.fill(0);
    }
  };
  for (const name of inputs) await add('tools/benchmark/' + name);
  await add('scripts/file-capture.mjs');
  for (const name of ['package.json', 'pnpm-workspace.yaml', 'pnpm-lock.yaml']) await add(name);
  for (const name of [
    'core',
    'api',
    'security',
    'logging',
    'telemetry',
    'metering',
    'proxy',
    'security-mtls',
    'tenant-routing',
  ]) {
    const walk = async (directory) => {
      for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
        const path = directory + '/' + entry.name;
        if (entry.isDirectory()) await walk(path);
        else if (entry.isFile() && /\.(?:js|json)$/.test(entry.name)) await add(path);
      }
    };
    await walk('packages/' + name + '/dist');
  }
  return source;
}

/** Fixed-rate approved HTTPS scope; no calibration, repetition or release assertion is implied. */
export function routingUpstreamPlan(args) {
  assert.ok(args.length >= 3 && ['--verify', '--smoke', '--measure'].includes(args[0]));
  return routingSustainedPlan([args[0], ...args.slice(1), '--scenario', 'local-dispatch']);
}

export async function runRoutingUpstream(args) {
  const plan = routingUpstreamPlan(args);
  if (plan.kind !== 'verify') assert.equal(process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE, '1');
  const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    requested = resolve(plan.output),
    parent = await realpath(dirname(requested)),
    output = join(parent, basename(requested));
  assert.equal(requested, plan.output);
  assert.ok(output !== root && !output.startsWith(root + sep));
  await mkdir(output, { mode: 0o700 });
  const require = createRequire(import.meta.url),
    sourceFilesSha256 = await provenance(root),
    metadata = upstreamArtifactMetadata({
      scenarioId: 'tenant-routing-fixed-approved-https-upstream',
      planKind: plan.kind,
      startedAt: new Date().toISOString(),
      loadProfile: {
        offeredRps: plan.rate,
        concurrency: plan.concurrency,
        warmupSeconds: plan.warmupSeconds,
        steadySeconds: plan.measuredSeconds,
      },
      gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
      workingTreeDirty:
        execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
          .length > 0,
      nodeVersion: process.version,
      sourceFilesSha256,
      environmentVersions: {
        node: process.version,
        openssl: process.versions.openssl,
        fastify: require('fastify/package.json').version,
        nativeProxy: require('@fastify/http-proxy/package.json').version,
        jose: require('jose/package.json').version,
      },
      hardware: {
        cpuModel: cpus()[0]?.model ?? null,
        logicalCpus: cpus().length,
        memoryBytes: totalmem(),
        architecture: arch(),
        platform: platform(),
        kernel: release(),
      },
      runner: {
        type: 'local-process',
        virtualization: null,
        cpuAffinity: null,
        governor: null,
        quotas: null,
      },
    });
  let authority, collector, writer, collectorQuality, activeMode, failure, cleanup;
  const cleanupFailures = [],
    profiles = [],
    tasks = new Set();
  const save = (name, value) =>
    saveUpstreamEvidence(output, name, { ...metadata, ...value }, authority?.fixture ?? {});
  try {
    authority = await startRoutingUpstreamAuthority();
    collector = createServer({ maxHeaderSize: 4096 }, (request, response) => {
      const task = (async () => {
        assert.ok(writer && activeMode && collectorQuality);
        assert.equal(request.method, 'POST');
        assert.ok(['/v1/traces', '/v1/metrics'].includes(request.url));
        const chunks = [];
        let bytes = 0;
        for await (const chunk of request) {
          bytes += chunk.length;
          assert.ok(bytes <= 1048576);
          chunks.push(chunk);
        }
        const text = Buffer.concat(chunks).toString('utf8');
        assertUpstreamPrivacy(text, authority.fixture);
        const body = JSON.parse(text);
        if (request.url === '/v1/metrics') {
          const metrics = JSON.stringify(body.resourceMetrics ?? []);
          for (const tenant of [authority.fixture.tenant, authority.fixture.otherTenant])
            assert.equal(
              metrics.includes(tenant),
              false,
              'Tenant identities cannot become metric values',
            );
          for (const resource of body.resourceMetrics ?? [])
            for (const scope of resource.scopeMetrics ?? [])
              for (const metric of scope.metrics ?? [])
                for (const point of (metric.sum ?? metric.histogram ?? metric.gauge)?.dataPoints ??
                  [])
                  for (const attribute of point.attributes ?? [])
                    assert.doesNotMatch(
                      attribute.key,
                      /tenant|request[._]?id|implementation|registry/i,
                    );
          collectorQuality.metricBodies++;
        } else collectorQuality.traceBodies++;
        writer.append(body);
        collectorQuality.bytes += bytes;
        response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
      })().catch(() => {
        if (collectorQuality) collectorQuality.failures++;
        response.writeHead(500).end('{}');
      });
      tasks.add(task);
      void task.finally(() => tasks.delete(task));
    });
    collector.requestTimeout = 5000;
    collector.headersTimeout = 5000;
    await new Promise((done, reject) => {
      collector.once('error', reject);
      collector.listen(0, '127.0.0.1', done);
    });
    const fixture = {
      ...authority.fixture,
      collectorEndpoint: 'http://127.0.0.1:' + collector.address().port,
    };
    for (const mode of upstreamModes) {
      activeMode = mode;
      collectorQuality = { metricBodies: 0, traceBodies: 0, bytes: 0, failures: 0 };
      const directory = join(output, mode.toLowerCase());
      await mkdir(directory, { mode: 0o700 });
      writer = await createRoutingPrivateWriter(join(directory, 'otlp.jsonl'), 67108864);
      let observed, raw, profileFailure;
      try {
        observed = await runSupervisedWorker(
          new URL('./routing-upstream-worker.mjs', import.meta.url),
          {
            mode,
            plan,
            output: directory,
            fixture,
            metadata,
          },
          {
            profile: plan.kind === 'measure' ? 'sustained' : 'standard',
            timeoutMs: plan.kind === 'measure' ? 290000 : 30000,
            sampleIntervalMs: plan.kind === 'measure' ? 40 : 20,
          },
        );
      } catch (error) {
        profileFailure = upstreamFailure('supervision', error);
      } finally {
        await Promise.all([...tasks]);
        try {
          raw = await writer.close();
        } catch (error) {
          profileFailure ??= upstreamFailure('collector-close', error);
        }
        writer = undefined;
      }
      const checkpoint = upstreamArtifactMetadata({
        ...metadata,
        mode,
        status: 'UNVERIFIED',
        startedAt: observed?.message?.result?.startedAt ?? null,
        result: observed?.message?.result ?? null,
        processTreeResource: observed?.resource ?? null,
        collector: {
          ...collectorQuality,
          artifact: raw
            ? { file: 'otlp.jsonl', ...raw }
            : { file: 'otlp.jsonl', bytes: null, records: null, sha256: null },
          metadataSidecar: mode.toLowerCase() + '-checkpoint.json',
        },
        failure: profileFailure ?? null,
        sampleCount: observed?.message?.result?.sampleCount ?? null,
        loadProfile: {
          offeredRps: plan.rate,
          concurrency: plan.concurrency,
          warmupSeconds: plan.warmupSeconds,
          steadySeconds: plan.measuredSeconds,
        },
        runIterationCount: 1,
      });
      profiles.push(checkpoint);
      await save(mode.toLowerCase() + '-checkpoint.json', checkpoint);
      if (profileFailure) throw new Error('The supervised upstream profile failed');
      assert.equal(observed.message?.ok, true);
      assert.equal(checkpoint.result.accepted, true);
      const resource = checkpoint.processTreeResource;
      assert.equal(resource.allChildrenWaited, true);
      assert.equal(resource.remainingOwnedProcesses, 0);
      assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
      assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
      assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
      assert.equal(collectorQuality.failures, 0);
      if (['STANDARD', 'DETAILED'].includes(mode)) assert.ok(collectorQuality.metricBodies > 0);
    }
  } catch (error) {
    failure = upstreamFailure(activeMode ?? 'setup', error);
  } finally {
    cleanupFailures.push(
      ...(await closeUpstreamResources([
        [
          'collector-writer-cleanup',
          async () => {
            if (writer) await writer.close();
          },
        ],
        [
          'collector-listener-cleanup',
          async () => {
            if (collector) {
              collector.closeAllConnections();
              await new Promise((done) => collector.close(done));
              await Promise.all([...tasks]);
            }
          },
        ],
        ['authority-cleanup', async () => authority?.close()],
      ])),
    );
    cleanup = cleanupFailures.length === 0;
    failure ??= cleanupFailures[0];
  }
  if (!failure) {
    try {
      assert.deepEqual(await provenance(root), sourceFilesSha256);
    } catch (error) {
      failure = upstreamFailure('post-cleanup-source-continuity', error);
    }
  }
  const report = upstreamArtifactMetadata({
    ...metadata,
    startedAt: profiles[0]?.startedAt ?? new Date().toISOString(),
    status: failure ? 'PARTIAL_UNVERIFIED' : 'PASS',
    accepted: !failure && cleanup,
    releaseGate: false,
    loadProfile: {
      offeredRps: plan.rate,
      concurrency: plan.concurrency,
      warmupSeconds: plan.warmupSeconds,
      steadySeconds: plan.measuredSeconds,
    },
    sampleCount: profiles.reduce((sum, row) => sum + (row.sampleCount ?? 0), 0),
    runIterationCount: 1,
    profiles,
    statisticalVariability: null,
    calibratedOverhead: null,
    failure: failure ?? null,
    cleanupFailures,
    ownedFixtureCleanupComplete: cleanup,
    limitations:
      'One fixed two-tenant GET JSON corpus with common public AuthService admission and row checks. Native proxy reference uses managed API/security scaffolding, not standalone Fastify. Public proxy lacks registry, provider audience/expiry verification and normalized response schema; its service secret is fixed trusted fixture material. Dispatcher/proxy repeat their own authentication. Native proxy lacks complete framework body/deadline/cancellation/SSRF/lifecycle policy. Child resources include gateway, owned HTTPS upstream, clients, raw recording and shared imports; parent issuer/collector resources excluded. Upstream active handler/socket counters are observed, internal pool queue pressure and independent resolution/auth spans unavailable. Not policy-equivalent overhead, calibrated throughput, full repetition, soak or release acceptance.',
  });
  await save(failure ? 'failure.json' : 'report.json', report);
  assert.equal(
    report.accepted,
    true,
    'Upstream comparison failed; partial private evidence is retained',
  );
  return {
    status: 'PASS',
    profiles: profiles.length,
    measured: report.measured,
    sampleCount: report.sampleCount,
    releaseGate: false,
    report: join(output, 'report.json'),
  };
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runRoutingUpstream(process.argv.slice(2)).then(
    (result) => console.log(JSON.stringify(result)),
    () => {
      console.error('Approved upstream comparison failed; retain private UNVERIFIED checkpoints');
      process.exitCode = 1;
    },
  );

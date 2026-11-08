// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { basename, dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { runOrder, quantile } from './http-analysis.mjs';
import { startCsrfFixture } from './csrf-fixture.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  assertCsrfPrivacy,
  csrfPlan,
  csrfReportQualification,
  csrfRejections,
  qualifyingCsrfLoad,
  readCsrfEnvironment,
  selectCsrfRate,
  writeCsrfObservation,
} from './csrf-policy.mjs';

const sourceFiles = [
  'csrf.mjs',
  'csrf-worker.mjs',
  'csrf-fixture.mjs',
  'csrf-policy.mjs',
  'csrf-workload.mjs',
  'csrf-resources.mjs',
  'gc-observer.mjs',
  'sessions-workload.mjs',
  'http-tls.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
]
  .map((name) => 'tools/benchmark/' + name)
  .concat(
    ['mfa-issuer', 'api-key-fixture', 'session-fixture', 'http-security-fixture'].flatMap(
      (name) => [
        'examples/postgres/test/integration/' + name + '.ts',
        'examples/postgres/dist-test/integration/' + name + '.js',
      ],
    ),
  );

/** Real providers and collector live outside the physically retired measured process tree. */
export async function runCsrfComparison(args = process.argv.slice(2)) {
  const plan = csrfPlan(args),
    root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    parent = await realpath(dirname(plan.output)),
    directory = resolve(parent, basename(plan.output));
  assert.ok(
    directory !== root && !directory.startsWith(root + sep),
    'Evidence must remain outside source',
  );
  await mkdir(directory, { mode: 0o700 });
  const git = (...argv) => execFileSync('git', argv, { cwd: root, encoding: 'utf8' }).trim();
  const source = {
    gitSha: git('rev-parse', 'HEAD'),
    workingTreeDirty: !!git('status', '--porcelain'),
    sourceFilesSha256: {},
  };
  for (const name of sourceFiles)
    source.sourceFilesSha256[name] = createHash('sha256')
      .update(await readFile(resolve(root, name)))
      .digest('hex');
  const startedAt = new Date().toISOString(),
    declaredEnvironment = plan.environmentFile
      ? await readCsrfEnvironment(plan.environmentFile)
      : null,
    metadata = declaredEnvironment?.metadata,
    hardware = {
      cpuModel: cpus()[0]?.model ?? null,
      logicalCpus: cpus().length,
      platform: platform(),
      kernel: release(),
      architecture: arch(),
      totalMemoryBytes: totalmem(),
      affinity: await readFile('/proc/self/status', 'utf8').then(
        (text) => text.match(/^Cpus_allowed_list:\s*(.*)$/m)?.[1] ?? null,
      ),
      governor: metadata?.cpuGovernor ?? null,
      runnerType: metadata?.runnerType ?? null,
      container: metadata
        ? {
            image: metadata.containerImage,
            cpuLimit: metadata.containerCpuLimit,
            memoryBytes: metadata.containerMemoryBytes,
            pidsLimit: metadata.containerPidsLimit,
          }
        : null,
    },
    require = createRequire(import.meta.url),
    versions = Object.fromEntries(
      await Promise.all(
        [
          'fastify',
          '@fastify/cookie',
          '@fastify/csrf',
          '@fastify/csrf-protection',
          '@fastify/helmet',
        ].map(async (name) => [
          name,
          JSON.parse(await readFile(require.resolve(name + '/package.json'), 'utf8')).version,
        ]),
      ),
    ),
    common = {
      scenarioId: 'security-http.csrf.verify',
      ...source,
      nodeVersion: process.version,
      hardware,
      startedAt,
      environment: {
        node: process.version,
        openssl: process.versions.openssl,
        dependencies: versions,
        framework: Object.fromEntries(
          await Promise.all(
            ['core', 'security-http', 'telemetry'].map(async (name) => [
              name,
              JSON.parse(await readFile(resolve(root, 'packages', name, 'package.json'), 'utf8'))
                .version,
            ]),
          ),
        ),
        manifest: declaredEnvironment,
        postgresVersion: null,
        postgresServerResources: null,
        metering: 'Not configured in this scoped CSRF middleware comparison',
      },
      observationCoverage: {
        latency: 'Full fresh HTTPS exchange with parent provider bridge',
        memory: 'Worker sampled RSS/heap mean and peak; separate supervised process-tree RSS',
        networkBytes: 'Response body bytes only; TLS and HTTP header bytes unobserved',
        databaseResources: 'Unsupported: PostgreSQL server CPU/RSS not observed',
        parentMemoryMean: 'Unsupported: parent observer retains peak, not mean',
        poolContention: 'Unsupported: independent PostgreSQL pool wait counters are not observed',
        confidence: 'Five independent repetitions remain deferred',
      },
    };
  let fixture,
    collector,
    capture,
    stage = 'fixture';
  const abort = new AbortController(),
    cancel = () => abort.abort();
  process.on('SIGINT', cancel);
  process.on('SIGTERM', cancel);
  const closeRuntime = async () => {
    try {
      if (collector?.listening) {
        collector.closeAllConnections();
        await new Promise((done) => collector.close(done));
      }
    } finally {
      await fixture?.close();
    }
  };
  const calibration = [],
    profiles = [];
  try {
    fixture = await startCsrfFixture();
    common.environment.postgresVersion = fixture.postgresVersion;
    common.environment.postgresTlsEncrypted = fixture.postgresTlsEncrypted;
    assert.equal(
      fixture.postgresTlsEncrypted,
      true,
      'The actual PostgreSQL provider connection is not encrypted',
    );
    if (metadata) assert.equal(metadata.postgresVersion, fixture.postgresVersion);
    collector = createServer({ maxHeaderSize: 4096 }, (request, response) => {
      const task = (async () => {
        assert.ok(capture);
        assert.equal(request.method, 'POST');
        assert.ok(['/v1/traces', '/v1/metrics'].includes(request.url));
        let size = 0;
        const chunks = [];
        for await (const chunk of request) {
          size += chunk.length;
          capture.bytes += chunk.length;
          assert.ok(
            size <= 1048576 && capture.bytes <= 67108864,
            'CSRF collector capacity exceeded',
          );
          chunks.push(chunk);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertCsrfPrivacy(body, fixture.fingerprints);
        capture.bodies.push(body);
        assert.ok(capture.bodies.length <= 2048);
        response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
      })()
        .catch(() => {
          if (capture) capture.errors++;
          if (!response.headersSent) response.writeHead(500);
          response.end('{}');
        })
        .finally(() => capture?.pending.delete(task));
      capture?.pending.add(task);
    });
    collector.requestTimeout = 5000;
    collector.headersTimeout = 5000;
    await new Promise((done, reject) => {
      collector.once('error', reject);
      collector.listen(0, '127.0.0.1', done);
    });
    const endpoint = 'http://127.0.0.1:' + collector.address().port;
    const profile = async (mode, rate, phase, index, timing) => {
      abort.signal.throwIfAborted();
      stage = phase + '-' + mode.toLowerCase();
      const profileStartedAt = new Date().toISOString();
      const canonical = (report) => {
        const record = report?.measured,
          values = record?.rawLatencyMs ?? [];
        return {
          ...common,
          ...csrfReportQualification(
            phase === 'calibration' ? 'smoke' : plan.kind,
            Boolean(
              values.length ||
              report?.measuredResource?.elapsedMs > 0 ||
              parentResource?.elapsedMs > 0,
            ),
          ),
          mode,
          phase,
          startedAt: record?.startedAt ?? profileStartedAt,
          loadProfile: {
            ratePerSecond: rate,
            concurrency: plan.concurrency,
            seed: plan.seed,
            ...timing,
            connection: 'Fresh TLS1.3 HTTPS exchange per request',
          },
          sampleCount: record?.completed ?? null,
          iterationCount: 1,
          percentilesMs: values.length
            ? {
                p50: quantile(values, 0.5),
                p95: quantile(values, 0.95),
                p99: quantile(values, 0.99),
                max: Math.max(...values),
              }
            : null,
          throughputOpsPerSecond: record ? record.completed / (record.elapsedMs / 1000) : null,
          errors: record?.errors ?? null,
          queueDrops: record ? record.schedulingDrops + record.saturationDrops : null,
          cpu: report?.measuredResource?.cpuDeltaMicros ?? null,
          memory: report?.measuredResource?.memoryBytes ?? null,
        };
      };
      const privateFixture = await fixture.profile();
      capture = { bytes: 0, bodies: [], errors: 0, pending: new Set() };
      let parentStopped = false;
      const stopObservation = observeSessionsParent(),
        stopParent = async () => {
          parentStopped = true;
          return {
            ...(await stopObservation.finishAsync()),
            scope:
              'Parent process during this worker lifetime: providers, external HMAC, SQL client, collector and waits; excludes grant issuance, later validation, GC delivery drain and checkpoint I/O; not PostgreSQL server CPU',
          };
        },
        began = performance.now();
      let result, processTreeResource, parentResource, independent, rejectedExports;
      try {
        const observed = await runSupervisedWorker(
          new URL('./csrf-worker.mjs', import.meta.url),
          {
            mode,
            rate,
            concurrency: plan.concurrency,
            ...timing,
            fixture: privateFixture,
            endpoint,
          },
          {
            timeoutMs: phase === 'measured' && plan.kind === 'measure' ? 300000 : 30000,
            profile: phase === 'measured' && plan.kind === 'measure' ? 'sustained' : 'standard',
            sampleIntervalMs: 50,
            signal: abort.signal,
          },
        );
        result = observed.message;
        processTreeResource = observed.resource;
        parentResource = await stopParent();
        await Promise.all([...capture.pending]);
        assert.equal(result.ok, true, 'The actual CSRF worker did not pass its public controls');
        assert.equal(result.report.controls, 9);
        assert.equal(result.report.mode, mode);
        for (const observed of [result.report.measuredResource, parentResource]) {
          assert.equal(observed.gcDelivery.invalidEntries, 0);
          assert.equal(observed.gcDelivery.observerDisconnected, true);
          assert.equal(observed.gcDelivery.drainedEventLoopTurns, 2);
        }
        assert.equal(processTreeResource.allChildrenWaited, true);
        assert.equal(processTreeResource.remainingOwnedProcesses, 0);
        assert.equal(processTreeResource.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(processTreeResource.descendantDiscoveryQuality.traversalLimitExceeded, false);
        assert.equal(processTreeResource.rssReadQuality.allObservedReadsAccessible, true);
        assert.equal(capture.errors, 0);
        assert.equal(result.report.warmup.offered, rate * timing.warmupSeconds);
        assert.equal(result.report.measured.offered, rate * timing.measuredSeconds);
        const enabled = ['STANDARD', 'DETAILED'].includes(mode);
        rejectedExports = csrfRejections(capture.bodies);
        if (enabled) {
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(result.report.quality[key], 0);
          assert.ok(capture.bodies.some((body) => body.resourceMetrics));
          assert.equal(
            rejectedExports,
            7,
            'Actual CSRF rejection exports do not match public denials',
          );
          if (mode === 'DETAILED') assert.ok(capture.bodies.some((body) => body.resourceSpans));
        } else {
          assert.equal(capture.bytes, 0);
          assert.equal(result.report.quality, null);
        }
        independent = fixture.verify(
          result.report.warmup.completed + result.report.measured.completed + 2,
        );
        const record = result.report.measured;
        assert.equal(
          record.offered,
          record.completed + record.errors + record.schedulingDrops + record.saturationDrops,
        );
        if (phase === 'measured') {
          assert.ok(
            qualifyingCsrfLoad(result.report.warmup),
            'CSRF warmup did not sustain the selected offered load',
          );
          assert.ok(
            qualifyingCsrfLoad(record),
            'CSRF measurement did not sustain the common selected load',
          );
        }
        const values = record.rawLatencyMs;
        return {
          ...canonical(result.report),
          rate,
          record,
          warmup: result.report.warmup,
          latencyMs: values.length
            ? {
                p50: quantile(values, 0.5),
                p95: quantile(values, 0.95),
                p99: quantile(values, 0.99),
                max: Math.max(...values),
              }
            : null,
          achievedOperationsPerSecond: record.completed / (record.elapsedMs / 1000),
          measuredResource: result.report.measuredResource,
          measuredCpuMicrosPer1000Operations: record.completed
            ? {
                user:
                  (result.report.measuredResource.cpuDeltaMicros.user * 1000) / record.completed,
                system:
                  (result.report.measuredResource.cpuDeltaMicros.system * 1000) / record.completed,
              }
            : null,
          processTreeResource,
          parentResource,
          independent,
          rejectedExports,
          collectorBytes: capture.bytes,
          measuredResponseBodyBytes: result.report.measuredResponseBytes,
        };
      } catch (error) {
        processTreeResource ??= error.resource;
        throw error;
      } finally {
        if (!parentStopped) parentResource = await stopParent();
        await Promise.all([...capture.pending]);
        await writeCsrfObservation(
          directory,
          (phase === 'calibration' ? 'calibration-' + index + '-' : 'measured-') +
            mode.toLowerCase(),
          {
            ...canonical(result?.report),
            rate,
            phase,
            timing,
            elapsedParentMs: performance.now() - began,
            report: result?.report ?? null,
            processTreeResource: processTreeResource ?? null,
            parentResource,
            independent: independent ?? null,
            independentProviderSnapshot: fixture.snapshot(),
            rejectedExports: rejectedExports ?? null,
            collector: { bytes: capture.bytes, errors: capture.errors },
          },
          fixture.fingerprints,
        );
      }
    };
    if (plan.kind === 'measure') {
      for (const [index, rate] of plan.rates.entries())
        for (const { mode } of runOrder(1, plan.seed))
          calibration.push({
            ...(await profile(mode, rate, 'calibration', index, plan.calibration)),
          });
    }
    const rate = plan.kind === 'measure' ? selectCsrfRate(plan.rates, calibration) : plan.rates[0];
    for (const { mode } of runOrder(1, plan.seed))
      profiles.push(await profile(mode, rate, 'measured', 0, plan.profile));
    stage = 'report';
    const report = {
      ...common,
      mode: 'COMPARISON',
      loadProfile: {
        offeredRatePerSecond: rate,
        concurrency: plan.concurrency,
        seed: plan.seed,
        ...plan.profile,
      },
      sampleCount: Object.fromEntries(profiles.map((row) => [row.mode, row.sampleCount])),
      iterationCount: 1,
      percentilesMs: Object.fromEntries(profiles.map((row) => [row.mode, row.percentilesMs])),
      throughputOpsPerSecond: Object.fromEntries(
        profiles.map((row) => [row.mode, row.throughputOpsPerSecond]),
      ),
      errors: Object.fromEntries(profiles.map((row) => [row.mode, row.errors])),
      queueDrops: Object.fromEntries(profiles.map((row) => [row.mode, row.queueDrops])),
      cpu: Object.fromEntries(profiles.map((row) => [row.mode, row.cpu])),
      memory: Object.fromEntries(profiles.map((row) => [row.mode, row.memory])),
      plan,
      rate,
      calibration,
      profiles,
      repetitions: 1,
      sufficientlyRepeated: false,
      confidenceInterval95: null,
      approvedOverheadBudgets: false,
      releaseGate: false,
      normativeProfileDuration: plan.kind === 'measure',
      ...csrfReportQualification(
        plan.kind,
        profiles.some((row) => row.timed),
      ),
      comparisons: profiles
        .filter((row) => row.mode !== 'BASELINE')
        .map((row) => {
          const baseline = profiles.find((candidate) => candidate.mode === 'BASELINE');
          const change = (base, candidate) => (base > 0 ? 100 * (candidate / base - 1) : null);
          return {
            mode: row.mode,
            p95ChangePercent: change(baseline.percentilesMs?.p95, row.percentilesMs?.p95),
            cpuPer1000ChangePercent: change(
              baseline.measuredCpuMicrosPer1000Operations
                ? baseline.measuredCpuMicrosPer1000Operations.user +
                    baseline.measuredCpuMicrosPer1000Operations.system
                : null,
              row.measuredCpuMicrosPer1000Operations
                ? row.measuredCpuMicrosPer1000Operations.user +
                    row.measuredCpuMicrosPer1000Operations.system
                : null,
            ),
            meanRssChangePercent: change(baseline.memory?.meanRss, row.memory?.meanRss),
            sufficientlyRepeated: false,
            confidenceInterval95: null,
            releaseGate: false,
          };
        }),
      sampling: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
      limits: [
        'One qualifying offered-load pilot is not five-repeat statistical calibration or release budget approval',
        'Five full repetitions and one-hour soak remain deferred',
        'Native verification reference omits the full framework issuer, lifecycle, cancellation and error normalization',
        'Fresh connection HTTPS latency includes client TLS and provider bridge round trips; response body bytes exclude transport/header bytes',
        'Measured worker resources exclude the parent providers/collector/SQL client and PostgreSQL server; parent lifetime resources are separate and include waits',
        'Supervised RSS is sampled summed RSS, not PSS or exact simultaneous physical memory; Python observer and external servers are excluded',
      ],
    };
    await closeRuntime();
    assertCsrfPrivacy(report, fixture.fingerprints);
    await writeFile(resolve(directory, 'report.json'), JSON.stringify(report, null, 2) + '\n', {
      flag: 'wx',
      mode: 0o600,
    });
    return report;
  } catch (error) {
    await writeFile(
      resolve(directory, 'failure.json'),
      JSON.stringify({
        ...common,
        validation: 'REJECTED',
        ...csrfReportQualification(
          plan.kind,
          profiles.some((row) => row.timed),
        ),
        stage,
        mode: null,
        loadProfile: plan.profile,
        sampleCount: null,
        iterationCount: 1,
        percentilesMs: null,
        throughputOpsPerSecond: null,
        errors: null,
        queueDrops: null,
        cpu: null,
        memory: null,
      }) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
    throw error;
  } finally {
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
    await closeRuntime();
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  runCsrfComparison().catch(() => {
    console.error('The CSRF comparison failed; inspect retained private observations');
    process.exitCode = 1;
  });

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { basename, dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runOrder, quantile } from './http-analysis.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import { createItalianEidFixture } from './italian-eid-fixture.mjs';
import {
  italianEidSustainedPlan,
  qualifyingItalianEidLoad,
  selectItalianEidRate,
  readItalianEidEnvironment,
} from './italian-eid-policy.mjs';

/** Evidence excludes raw identity material, including protocol tokens, names and private endpoints. */
export function assertItalianEidEvidence(value, privateValues) {
  const encoded = JSON.stringify(value);
  for (const secret of privateValues)
    assert.equal(
      encoded.includes(secret),
      false,
      'Private identity material reached comparison evidence',
    );
  assert.doesNotMatch(
    encoded,
    /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  );
}

export function italianEidIdentityMetrics(bodies, system) {
  const observations = new Map();
  for (const body of bodies)
    for (const resource of body.resourceMetrics ?? [])
      for (const scope of resource.scopeMetrics ?? [])
        for (const metric of scope.metrics ?? []) {
          if (!metric.name.startsWith(system + '.')) continue;
          assert.ok(
            [
              'spid.handshakes',
              'spid.trust.failures',
              'cie.authentication.duration',
              'cie.federation.checks',
              'cie.failures',
            ].includes(metric.name),
          );
          const data = metric.sum ?? metric.histogram;
          assert.ok(data && [1, 2].includes(data.aggregationTemporality));
          for (const point of data.dataPoints ?? []) {
            const attributes = Object.fromEntries(
              (point.attributes ?? []).map((attribute) => [
                attribute.key,
                attribute.value?.stringValue,
              ]),
            );
            assert.deepEqual(Object.keys(attributes).sort(), [
              system + '.operation',
              system + '.outcome',
            ]);
            assert.ok(
              [
                'begin_authentication',
                'consume_authentication',
                'metadata',
                'verify_federation_trust',
                'health',
                'bootstrap',
              ].includes(attributes[system + '.operation']),
            );
            assert.ok(
              [
                'ok',
                'unavailable',
                'federation',
                'assurance',
                'configuration',
                'closed',
                'not_ready',
                'cancelled',
                'timeout',
              ].includes(attributes[system + '.outcome']),
            );
            const count = Number(metric.sum ? (point.asInt ?? point.asDouble) : point.count);
            assert.ok(Number.isSafeInteger(count) && count >= 0);
            const identity = JSON.stringify([metric.name, attributes, point.startTimeUnixNano]),
              key =
                data.aggregationTemporality === 1 ? identity + ':' + point.timeUnixNano : identity,
              previous = observations.get(key);
            if (!previous || count > previous.count)
              observations.set(key, {
                name: metric.name,
                unit: metric.unit ?? '',
                attributes,
                count,
                kind: metric.sum ? 'counter' : 'histogram',
                temporality: data.aggregationTemporality,
              });
          }
        }
  assert.ok(observations.size <= 8192);
  return [...observations.values()];
}

/** Replay and malformed metadata are distinct public federation failures, each observed once. */
export function assertSpidFailureControls(metrics) {
  const failures = metrics.filter((point) => point.name === 'spid.trust.failures');
  for (const operation of ['consume_authentication', 'verify_federation_trust'])
    assert.equal(
      failures
        .filter(
          (point) =>
            point.attributes['spid.operation'] === operation &&
            point.attributes['spid.outcome'] === 'federation',
        )
        .reduce((total, point) => total + point.count, 0),
      1,
      'Actual SPID failure controls do not reconcile by operation',
    );
  assert.equal(
    failures.reduce((total, point) => total + point.count, 0),
    2,
    'Unexpected SPID federation failures reached the comparison',
  );
}

/** These direct adapters publish metrics only; unsolicited traces would invalidate their measured scope. */
export function assertItalianEidMetricOnlyTracing(quality, bodies) {
  for (const name of ['spansStarted', 'spansEnded', 'activeSpans'])
    assert.equal(quality[name], 0, 'The metrics-only identity adapter unexpectedly created a span');
  assert.equal(
    bodies.filter((body) => Object.hasOwn(body, 'resourceSpans')).length,
    0,
    'Unexpected trace payload reached the metrics-only identity collector',
  );
}

/** Sustained timing is a controlled pilot, never a claim of native federation-policy equivalence. */
export async function runItalianEidSustained(args) {
  const plan = italianEidSustainedPlan(args),
    root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    parent = await realpath(dirname(plan.output)),
    directory = resolve(parent, basename(plan.output));
  assert.equal(resolve(plan.output), plan.output);
  assert.ok(
    directory !== root && !directory.startsWith(root + sep),
    'Keep eID evidence outside source',
  );
  assert.equal(
    process.env.ARKENIVA_EID_BENCHMARK_DISPOSABLE,
    '1',
    'Italian eID measurement requires a disposable environment',
  );
  const environment = await readItalianEidEnvironment(plan.environmentFile);
  await mkdir(directory, { mode: 0o700 });
  const git = (...argv) => execFileSync('git', argv, { cwd: root, encoding: 'utf8' }).trim(),
    source = {
      gitSha: git('rev-parse', 'HEAD'),
      workingTreeDirty: !!git('status', '--porcelain'),
      sourceFilesSha256: {},
    };
  for (const name of [
    'italian-eid.mjs',
    'italian-eid-sustained.mjs',
    'italian-eid-policy.mjs',
    'italian-eid-fixture.mjs',
    'italian-eid-workload.mjs',
    'italian-eid-sustained-worker.mjs',
    'gc-observer.mjs',
    'sessions-workload.mjs',
    'supervised-resources.mjs',
    'supervised-resources.py',
    'supervised-bridge.mjs',
  ])
    source.sourceFilesSha256[name] = createHash('sha256')
      .update(await readFile(new URL(name, import.meta.url)))
      .digest('hex');
  const readConstraint = async (name) =>
      readFile('/sys/fs/cgroup/' + name, 'utf8').then(
        (text) => text.trim(),
        () => null,
      ),
    hardware = {
      cpuModel: cpus()[0]?.model ?? null,
      logicalCpus: cpus().length,
      architecture: arch(),
      platform: platform(),
      kernel: release(),
      memoryBytes: totalmem(),
      cpuMax: await readConstraint('cpu.max'),
      memoryMax: await readConstraint('memory.max'),
      pidsMax: await readConstraint('pids.max'),
      cpuGovernor: await readFile(
        '/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor',
        'utf8',
      ).then(
        (text) => text.trim(),
        () => null,
      ),
      cpuAffinity: await readFile('/proc/self/status', 'utf8').then(
        (text) => text.match(/^Cpus_allowed_list:\s*(.*)$/m)?.[1] ?? null,
        () => null,
      ),
    };
  let authority,
    collector,
    capture,
    stage = 'fixture';
  const calibration = [],
    profiles = [];
  try {
    authority = await createItalianEidFixture(plan.system);
    collector = createServer({ maxHeaderSize: 4096 }, (request, response) => {
      const observation = capture;
      const task = (async () => {
        assert.ok(observation);
        assert.equal(request.method, 'POST');
        assert.ok(['/v1/traces', '/v1/metrics'].includes(request.url));
        let size = 0;
        const chunks = [];
        for await (const chunk of request) {
          size += chunk.length;
          observation.bytes += chunk.length;
          assert.ok(size <= 1048576 && observation.bytes <= 67108864);
          chunks.push(chunk);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertItalianEidEvidence(body, authority.privacyValues);
        observation.bodies.push(body);
        assert.ok(observation.bodies.length <= 2048);
        response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
      })()
        .catch(() => {
          if (observation) observation.errors++;
          if (!response.headersSent) response.writeHead(500);
          response.end('{}');
        })
        .finally(() => observation?.pending.delete(task));
      observation?.pending.add(task);
    });
    collector.requestTimeout = 5000;
    collector.headersTimeout = 5000;
    await new Promise((done, reject) => {
      collector.once('error', reject);
      collector.listen(0, '127.0.0.1', done);
    });
    const endpoint = 'http://127.0.0.1:' + collector.address().port;
    const profile = async (mode, rate, phase, index, timing) => {
      stage = phase + '-' + mode.toLowerCase();
      capture = { bytes: 0, errors: 0, bodies: [], pending: new Set() };
      const startedAt = new Date().toISOString();
      const parentOwnership = { finish: observeSessionsParent() };
      let result,
        resource,
        parentResource,
        accepted = false;
      try {
        const observed = await runSupervisedWorker(
          new URL('./italian-eid-sustained-worker.mjs', import.meta.url),
          {
            mode,
            fixture: authority.fixture,
            endpoint,
            rate,
            concurrency: plan.concurrency,
            ...timing,
          },
          {
            profile: phase === 'measured' ? 'sustained' : 'standard',
            timeoutMs: phase === 'measured' ? 300000 : 30000,
            sampleIntervalMs: 50,
            trustAnchorFile: authority.fixture.caFile,
          },
        );
        result = observed.message;
        resource = observed.resource;
        const finishedParent = parentOwnership.finish;
        parentOwnership.finish = undefined;
        parentResource = await finishedParent.finishAsync();
        await Promise.all([...capture.pending]);
        assert.equal(
          result.ok,
          true,
          'The public eID worker failed its protocol or security controls',
        );
        assert.equal(result.report.mode, mode);
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
        assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
        assert.equal(resource.rssReadQuality.allObservedReadsAccessible, true);
        assert.equal(capture.errors, 0);
        const { measured: record, warmup } = result.report;
        assert.equal(record.offered, rate * timing.measuredSeconds);
        assert.equal(warmup.offered, rate * timing.warmupSeconds);
        for (const value of [record, warmup])
          assert.equal(
            value.offered,
            value.completed + value.errors + value.schedulingDrops + value.saturationDrops,
          );
        const enabled = ['STANDARD', 'DETAILED'].includes(mode),
          metrics = italianEidIdentityMetrics(capture.bodies, plan.system),
          metricCount = (name) =>
            metrics
              .filter((point) => point.name === name)
              .reduce((total, point) => total + point.count, 0);
        if (enabled) {
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(result.report.quality[key], 0);
          assert.equal(
            metricCount(plan.system === 'spid' ? 'spid.handshakes' : 'cie.authentication.duration'),
            2 * (record.completed + warmup.completed + 1) + 1,
            'Actual exported public authentication observations do not reconcile',
          );
          if (plan.system === 'spid') assertSpidFailureControls(metrics);
          else assert.ok(metricCount('cie.federation.checks') >= 2);
          assertItalianEidMetricOnlyTracing(result.report.quality, capture.bodies);
        } else {
          assert.equal(capture.bytes, 0);
          assert.equal(result.report.quality, null);
        }
        if (phase === 'measured') {
          assert.ok(
            qualifyingItalianEidLoad(record),
            'The selected eID rate did not sustain measured offers',
          );
          assert.ok(
            qualifyingItalianEidLoad(warmup),
            'The selected eID rate did not sustain warmup offers',
          );
        }
        accepted = true;
        const samples = record.rawLatencyMs;
        return {
          mode,
          rate,
          startedAt,
          record,
          warmup,
          sampleCount: samples.length,
          iterations: samples.length,
          latencyMilliseconds: samples.length
            ? {
                p50: quantile(samples, 0.5),
                p95: quantile(samples, 0.95),
                p99: quantile(samples, 0.99),
                max: Math.max(...samples),
              }
            : null,
          throughputPerSecond: record.completed / (record.elapsedMs / 1000),
          errors: record.errors,
          measuredResource: result.report.measuredResource,
          processTreeResource: resource,
          parentResource: {
            ...parentResource,
            scope:
              'Separate parent lifetime per profile: HTTPS issuer, external test state/secret/authority ports and OTLP collector, including worker waits; not worker CPU',
            postgresServerResources: null,
          },
          independent: result.report.independent,
          queueQuality: result.report.quality,
          logBytes: result.report.logBytes,
          actualIdentityMetrics: metrics,
          collectorBytes: capture.bytes,
        };
      } catch (error) {
        resource ??= error.resource;
        throw error;
      } finally {
        if (parentOwnership.finish) {
          const unfinishedParent = parentOwnership.finish;
          parentOwnership.finish = undefined;
          parentResource = await unfinishedParent.finishAsync();
        }
        await Promise.all([...capture.pending]);
        const observation = {
          ...source,
          nodeVersion: process.version,
          mode,
          rate,
          phase,
          startedAt,
          timing,
          report: result?.report ?? null,
          processTreeResource: resource ?? null,
          parentResource,
          collector: { bytes: capture.bytes, errors: capture.errors },
          profileChecksPassed: accepted,
          validation: 'UNVERIFIED',
          releaseGate: false,
        };
        assertItalianEidEvidence(observation, authority.privacyValues);
        await writeFile(
          resolve(
            directory,
            (phase === 'calibration' ? 'calibration-' + index + '-' : 'measured-') +
              mode.toLowerCase() +
              '-observations.json',
          ),
          JSON.stringify(observation, null, 2) + '\n',
          { flag: 'wx', mode: 0o600 },
        );
      }
    };
    for (const [index, rate] of plan.rates.entries())
      for (const { mode } of runOrder(1, plan.seed))
        calibration.push(await profile(mode, rate, 'calibration', index, plan.calibration));
    const rate = selectItalianEidRate(plan.rates, calibration);
    for (const { mode } of runOrder(1, plan.seed))
      profiles.push(await profile(mode, rate, 'measured', 0, plan.profile));
    const independent = authority.observations();
    assert.equal(independent.pendingCodes, 0);
    assert.equal(independent.activeRequests, 0);
    assert.equal(independent.providerFailures, 0);
    const report = {
      scenarioId: plan.system + '-oidc.protocol-and-public-federation',
      ...source,
      nodeVersion: process.version,
      hardware,
      environment,
      loadProfile: { ...plan, rate, fixedConcurrency: plan.concurrency },
      mode: 'all-four-profiles',
      startedAt: profiles[0].startedAt,
      calibration,
      profiles,
      independent,
      sourceCoverage: {
        protocol:
          'Real verified HTTPS, signed authorization request, PKCE, private-key client authentication, signed ID Token and encrypted signed UserInfo',
        framework:
          'Public federation membership/status, protected one-use state and genuine canonical AuthService provenance',
        nativeBaseline:
          'Stock openid-client protocol verification only; federation, canonical mapping, durable state, admission and lifecycle policies are not equivalent',
        state: 'Bounded test-only in-memory state SPI; no shared production backend',
      },
      environmentVersions: {
        node: process.version,
        openssl: process.versions.openssl,
        openidClient: '6.8.8',
        jose: '6.2.13',
        externalDatabase: 'not applicable',
        externalIdentityProvider:
          'owned controlled HTTPS fixture, no public account or physical card',
      },
      sampling: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
      adapterTracing: {
        instrumented: false,
        observedStartedSpans: 0,
        observedEndedSpans: 0,
        actualTraceBodies: 0,
        reason:
          'The direct SPID/CIE adapters expose approved counters/histograms without per-operation spans; no synthetic trace is added',
      },
      measured: true,
      repetitions: 1,
      sufficientlyRepeated: false,
      confidenceInterval95: null,
      approvedOverheadBudgets: false,
      policyEquivalentBaseline: false,
      releaseGate: false,
      limitations: [
        'This is one sustained controlled pilot, not a complete Italian eID capacity or accreditation result',
        'Native protocol timings cannot establish equivalent Italian federation policy overhead',
        'Five full repetitions and one-hour soak remain deferred',
        'Worker resources and separate parent lifetime resources are reported separately; no complete infrastructure parity is claimed',
        'SPID SAML and official external interoperability/accreditation remain separate scenarios',
      ],
    };
    assertItalianEidEvidence(report, authority.privacyValues);
    await writeFile(resolve(directory, 'report.json'), JSON.stringify(report, null, 2) + '\n', {
      flag: 'wx',
      mode: 0o600,
    });
    return report;
  } catch (error) {
    await writeFile(
      resolve(directory, 'failure.json'),
      JSON.stringify({ ...source, stage, validation: 'REJECTED', releaseGate: false }) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
    throw error;
  } finally {
    if (collector?.listening) {
      collector.closeAllConnections();
      await new Promise((done) => collector.close(done));
    }
    await authority?.close();
  }
}

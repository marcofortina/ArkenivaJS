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
import { createItalianSpidSamlFixture } from './italian-spid-saml-fixture.mjs';
import {
  italianSpidSamlPlan,
  spidSamlReportQualification,
  qualifyingSpidSamlLoad,
  selectSpidSamlRate,
  readSpidSamlEnvironment,
} from './italian-spid-saml-policy.mjs';
import {
  assertItalianEidEvidence,
  italianEidIdentityMetrics,
  assertSpidFailureControls,
  assertItalianEidMetricOnlyTracing,
} from './italian-eid-sustained.mjs';

/** Sustained timing is a controlled pilot, never a claim of native federation-policy equivalence. */
export async function runItalianSpidSaml(args = process.argv.slice(2)) {
  const plan = italianSpidSamlPlan(args),
    root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    parent = await realpath(dirname(plan.output)),
    directory = resolve(parent, basename(plan.output));
  assert.equal(resolve(plan.output), plan.output);
  assert.ok(
    directory !== root && !directory.startsWith(root + sep),
    'Keep eID evidence outside source',
  );
  assert.ok(
    plan.kind === 'verify' || process.env.ARKENIVA_EID_BENCHMARK_DISPOSABLE === '1',
    'SPID SAML measurement requires a disposable environment',
  );
  const environment = await readSpidSamlEnvironment(plan.environmentFile);
  await mkdir(directory, { mode: 0o700 });
  const git = (...argv) => execFileSync('git', argv, { cwd: root, encoding: 'utf8' }).trim(),
    source = {
      gitSha: git('rev-parse', 'HEAD'),
      workingTreeDirty: !!git('status', '--porcelain'),
      sourceFilesSha256: {},
    };
  for (const name of [
    'italian-spid-saml.mjs',
    'italian-eid-sustained.mjs',
    'italian-spid-saml-policy.mjs',
    'italian-eid-policy.mjs',
    'italian-spid-saml-fixture.mjs',
    'italian-spid-saml-workload.mjs',
    'italian-eid-workload.mjs',
    'italian-spid-saml-worker.mjs',
    '../../packages/identity-spid/dist-test/fixtures/saml-metadata.js',
    '../../packages/identity-spid/dist-test/fixtures/saml-response.js',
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
    authority = await createItalianSpidSamlFixture();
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
          new URL('./italian-spid-saml-worker.mjs', import.meta.url),
          {
            mode,
            fixture: authority.fixture,
            endpoint,
            rate,
            concurrency: plan.concurrency,
            ...timing,
          },
          {
            profile: phase === 'measured' && plan.kind === 'measure' ? 'sustained' : 'standard',
            timeoutMs: phase === 'measured' && plan.kind === 'measure' ? 300000 : 30000,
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
          metrics = italianEidIdentityMetrics(capture.bodies, 'spid'),
          metricCount = (name) =>
            metrics
              .filter((point) => point.name === name)
              .reduce((total, point) => total + point.count, 0);
        if (enabled) {
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(result.report.quality[key], 0);
          assert.equal(
            metricCount('spid.handshakes'),
            2 * (record.completed + warmup.completed + 1) + 1,
            'Actual exported public authentication observations do not reconcile',
          );
          assertSpidFailureControls(metrics);
          assertItalianEidMetricOnlyTracing(result.report.quality, capture.bodies);
        } else {
          assert.equal(capture.bytes, 0);
          assert.equal(result.report.quality, null);
        }
        if (phase === 'measured') {
          assert.ok(
            qualifyingSpidSamlLoad(record),
            'The selected eID rate did not sustain measured offers',
          );
          assert.ok(
            qualifyingSpidSamlLoad(warmup),
            'The selected eID rate did not sustain warmup offers',
          );
        }
        accepted = true;
        const samples = record.rawLatencyMs;
        return {
          mode,
          ...spidSamlReportQualification(
            phase === 'calibration' ? 'smoke' : plan.kind,
            Boolean(
              samples.length ||
              result.report.measuredResource?.elapsedMs > 0 ||
              parentResource?.elapsedMs > 0,
            ),
          ),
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
          ...spidSamlReportQualification(
            phase === 'calibration' ? 'smoke' : plan.kind,
            Boolean(
              result?.report?.measured?.rawLatencyMs?.length ||
              result?.report?.measuredResource?.elapsedMs > 0 ||
              parentResource?.elapsedMs > 0,
            ),
          ),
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
    if (plan.kind === 'measure')
      for (const [index, rate] of plan.rates.entries())
        for (const { mode } of runOrder(1, plan.seed))
          calibration.push(await profile(mode, rate, 'calibration', index, plan.calibration));
    const rate =
      plan.kind === 'measure' ? selectSpidSamlRate(plan.rates, calibration) : plan.rates[0];
    for (const { mode } of runOrder(1, plan.seed))
      profiles.push(await profile(mode, rate, 'measured', 0, plan.profile));
    const independent = authority.observations();
    assert.equal(independent.activeRequests, 0);
    assert.equal(independent.providerFailures, 0);
    const allRows = [...calibration, ...profiles],
      cycles = (row) => row.warmup.completed + row.record.completed + 1;
    assert.equal(
      independent.signedRedirects,
      allRows.reduce((total, row) => total + cycles(row), 0),
    );
    assert.equal(independent.issuedResponses, independent.signedRedirects);
    assert.equal(
      independent.canonicalTokens,
      allRows
        .filter((row) => row.mode !== 'BASELINE')
        .reduce((total, row) => total + cycles(row), 0),
    );
    const report = {
      scenarioId: 'spid-saml.registered-profile-and-signed-post',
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
      sampleCount: profiles.reduce((total, row) => total + row.record.completed, 0),
      iterations: profiles.map((row) => ({ mode: row.mode, count: row.record.completed })),
      percentilesAndThroughput: profiles.map((row) => ({
        mode: row.mode,
        latencyMilliseconds: row.latencyMilliseconds,
        throughputPerSecond: plan.kind === 'verify' ? null : row.throughputPerSecond,
      })),
      errors: profiles.reduce((total, row) => total + row.record.errors, 0),
      cpuAndRss: profiles.map((row) => ({ mode: row.mode, resource: row.measuredResource })),
      queueQuality: profiles.map((row) => ({ mode: row.mode, quality: row.queueQuality })),
      sourceCoverage: {
        protocol:
          'Real HTTPS registry and status, independently verified signed Redirect, actual double-signed POST response/assertion and stock SAML correlation verification',
        framework:
          'Public federation membership/status, protected one-use state and genuine canonical AuthService provenance',
        nativeBaseline:
          'Stock node-saml protocol verification only; Italian registry/profile, canonical mapping, protected state, admission and lifecycle policies are not equivalent',
        state: 'Bounded test-only in-memory state SPI; no shared production backend',
      },
      environmentVersions: {
        node: process.version,
        openssl: process.versions.openssl,
        nodeSaml: '5.1.0',
        xmlCrypto: '6.4.0',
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
          'The direct registered SPID adapter emits approved metrics without per-operation spans; no synthetic trace is added',
      },
      ...spidSamlReportQualification(
        plan.kind,
        profiles.some((row) => row.timed),
      ),
      normativeProfileDuration: plan.kind === 'measure',
      repetitions: 1,
      sufficientlyRepeated: false,
      confidenceInterval95: null,
      approvedOverheadBudgets: false,
      policyEquivalentBaseline: false,
      releaseGate: false,
      limitations: [
        'Controlled protocol comparison; normative sustained duration applies only to --measure, without full capacity or accreditation acceptance',
        'Native protocol timings cannot establish equivalent Italian federation policy overhead',
        'Five full repetitions and one-hour soak remain deferred',
        'Worker resources and separate parent lifetime resources are reported separately; no complete infrastructure parity is claimed',
        'Official external interoperability/accreditation remains an external gate',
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
      JSON.stringify({
        ...source,
        stage,
        validation: 'REJECTED',
        ...spidSamlReportQualification(
          plan.kind,
          profiles.some((row) => row.timed),
        ),
        diagnostics: authority?.diagnostics() ?? [],
        counters: authority?.observations() ?? null,
      }) + '\n',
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

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  runItalianSpidSaml().catch(() => {
    console.error('The SPID SAML comparison failed; inspect retained private observations');
    process.exitCode = 1;
  });

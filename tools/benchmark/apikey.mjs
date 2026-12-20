// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFileSync, fork } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, realpath, mkdir, writeFile } from 'node:fs/promises';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { basename, dirname, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { apiKeyFixture } from '../../examples/postgres/dist-test/integration/api-key-fixture.js';
import { countSensitiveValues, fingerprint } from './mfa-privacy.mjs';
import { wrongApiKeySecret } from './apikey-denials.mjs';
import { runOrder } from './http-analysis.mjs';
import {
  credentialIdentifier,
  credentialGuard,
  privateCredentialJson,
  writeApiKeyObservation,
} from './apikey-observations.mjs';
import { apiKeyOfferedLoadFailure } from './apikey-calibration-policy.mjs';
import {
  parseApiKeyBenchmarkArguments,
  createApiKeyProviderTimingCapture,
} from './apikey-provider-timings.mjs';

export const apiKeyBenchmarkSourceFiles = Object.freeze([
  'pnpm-lock.yaml',
  'tools/benchmark/package.json',
  'tools/benchmark/apikey.mjs',
  'tools/benchmark/apikey-observations.mjs',
  'tools/benchmark/apikey-provider-timings.mjs',
  'tools/benchmark/apikey-calibration-policy.mjs',
  'tools/benchmark/apikey-worker.mjs',
  'tools/benchmark/monotonic-deadline.mjs',
  'tools/benchmark/apikey-native.mjs',
  'tools/benchmark/apikey-denials.mjs',
  'tools/benchmark/gc-observer.mjs',
  'tools/benchmark/http-analysis.mjs',
  'tools/benchmark/mfa-privacy.mjs',
  ...['contracts', 'index', 'observation', 'runtime', 'service', 'validation'].map(
    (name) => 'packages/security-apikey/src/' + name + '.ts',
  ),
  ...['api-key-fixture', 'mfa-issuer', 'security-state-fixture'].map(
    (name) => 'examples/postgres/test/integration/' + name + '.ts',
  ),
  ...['security-state-store', 'security-store-support', 'security-store-contracts'].map(
    (name) => 'examples/postgres/src/' + name + '.ts',
  ),
]);

const workerTimeoutMs = 60000;

/** Bound OTLP intake across all profiles of the same benchmark run. */
export function createApiKeyReceiver(currentCapture) {
  let totalBytes = 0,
    activeRequests = 0;
  const receiver = createServer({ maxHeaderSize: 4096 }, (request, response) => {
    const capture = currentCapture();
    if (
      !capture ||
      request.method !== 'POST' ||
      !['/v1/traces', '/v1/metrics'].includes(request.url) ||
      activeRequests >= 8
    ) {
      response.writeHead(503);
      response.end();
      return;
    }
    activeRequests++;
    capture.requests++;
    let bytes = 0,
      finished = false;
    const chunks = [];
    const finish = () => {
      if (!finished) {
        finished = true;
        activeRequests--;
      }
    };
    request.once('aborted', finish);
    request.once('error', finish);
    response.once('close', finish);
    request.on('data', (chunk) => {
      bytes += chunk.length;
      totalBytes += chunk.length;
      if (bytes > 1048576 || totalBytes > 33554432) request.destroy();
      else chunks.push(chunk);
    });
    request.once('end', () => {
      try {
        const body = Buffer.concat(chunks),
          value = JSON.parse(body.toString()),
          digest = fingerprint(body);
        if (capture.digests.has(digest)) capture.repeatedBodies++;
        capture.digests.add(digest);
        capture.bodies.push(value);
        capture.bytes += bytes;
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end('{}');
      } catch {
        response.writeHead(400);
        response.end();
      } finally {
        finish();
      }
    });
  });
  // Sparse trace exports can race idle expiry. Keep this socket for one worker
  // and retire it explicitly when the profile ends, including failure paths.
  receiver.keepAliveTimeout = workerTimeoutMs + 1000;
  receiver.requestTimeout = 2000;
  receiver.headersTimeout = 2000;
  return receiver;
}

/** Own one complete fixture, four verifier workers and their physical cleanup. */
export async function runApiKeyBenchmark(args = process.argv.slice(2)) {
  const selection = parseApiKeyBenchmarkArguments(args),
    diagnosticMode = selection.diagnosticMode,
    denied = selection.denied === true,
    calibrationRate = selection.calibrationRate;
  if (calibrationRate !== undefined)
    assert.equal(
      process.env.ARKENIVA_APIKEY_CALIBRATION_DISPOSABLE,
      '1',
      'Rate calibration requires an explicitly disposable runner',
    );
  if (denied)
    assert.equal(
      process.env.ARKENIVA_APIKEY_DENIAL_BENCHMARK_DISPOSABLE,
      '1',
      'Denial sampling requires an explicitly disposable runner',
    );
  if (diagnosticMode)
    assert.ok(
      process.env.ARKENIVA_APIKEY_PROVIDER_DIAGNOSTIC_DISPOSABLE === '1',
      'Provider diagnostics require an explicitly disposable runner',
    );
  assert.equal(
    process.env.ARKENIVA_POSTGRES_DISPOSABLE,
    '1',
    'An owned disposable verified-TLS database is required',
  );
  const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    requested = resolve(selection.directory);
  assert.equal(selection.directory, requested, 'The report path must be absolute and normalized');
  const parent = await realpath(dirname(requested)),
    directory = resolve(parent, basename(requested));
  assert.ok(
    directory !== root && !directory.startsWith(root + sep),
    'Benchmark evidence must remain outside the product repository',
  );
  await mkdir(directory, { mode: 0o700 });
  const sourceFiles = apiKeyBenchmarkSourceFiles;
  const hashes = async () =>
    Object.fromEntries(
      await Promise.all(
        sourceFiles.map(async (file) => [
          file,
          createHash('sha256')
            .update(await readFile(resolve(root, file)))
            .digest('hex'),
        ]),
      ),
    );
  const measuredSources = await hashes(),
    modes = diagnosticMode ? [diagnosticMode] : runOrder(1, 193).map((entry) => entry.mode),
    reports = [];
  const captures = new Map(),
    controllers = new Map(),
    tasks = new Set();
  let activeMode,
    currentChild,
    currentChildClosed = Promise.resolve(),
    backend;
  const receiver = createApiKeyReceiver(() => captures.get(activeMode));
  const startedAt = new Date().toISOString();
  try {
    backend = await apiKeyFixture();
    const session = await backend.session(),
      issued = await session.run(() =>
        backend.first.keys.issue(session.subject, {
          scopes: ['orders.read'],
          expiresAt: new Date(Date.now() + 300000).toISOString(),
          allowedIpRanges: ['192.0.2.0/24'],
        }),
      );
    const fixture = {
      token: issued.value,
      keyId: issued.id,
      subject: session.subject,
      keyRef: backend.settings.hmacKeyRef,
      context: { clientIp: '192.0.2.15' },
    };
    const submitted = denied ? wrongApiKeySecret(fixture.token) : fixture.token,
      guard = credentialGuard(fixture.token, submitted);
    const providerMethods = new Map();
    for (const name of [
      'read',
      'claimOnce',
      'compareAndSet',
      'atomicBatch',
      'listByOwner',
      'bumpOwnerEpoch',
      'currentOwnerEpoch',
    ])
      providerMethods.set(
        'store.' + name,
        backend.settings.store.store[name].bind(backend.settings.store.store),
      );
    for (const name of ['digest', 'verify'])
      providerMethods.set('hmac.' + name, backend.settings.hmac[name].bind(backend.settings.hmac));
    providerMethods.set(
      'authority.require',
      backend.settings.authority.require.bind(backend.settings.authority),
    );
    const totalAttempts = async () =>
      Number(
        (
          await backend.backend.app.sql.queryOne('main', {
            text: `SELECT COALESCE(sum((body::jsonb->>'count')::bigint),0)::text AS attempts FROM ${backend.backend.schema}.security_records WHERE namespace=:namespace AND id LIKE :pattern`,
            bindings: { namespace: 'apikey.attempts.v1', pattern: 'verify-%' },
          })
        ).attempts,
      );
    const server = await backend.backend.app.sql.queryOne('main', {
      text: "SELECT current_setting('server_version') AS version",
    });
    await new Promise((resolve, reject) => {
      receiver.once('error', reject);
      receiver.listen(0, '127.0.0.1', () => {
        receiver.removeListener('error', reject);
        resolve();
      });
    });
    const address = receiver.address();
    assert.ok(address && typeof address !== 'string');
    const collector = 'http://127.0.0.1:' + address.port;
    for (const mode of modes) {
      activeMode = mode;
      const capture = { requests: 0, bytes: 0, repeatedBodies: 0, digests: new Set(), bodies: [] };
      captures.set(mode, capture);
      const parentCpu = process.cpuUsage(),
        parentRss = process.memoryUsage().rss,
        parentStart = performance.now();
      if (denied) {
        const control = await backend.first.keys.verify(fixture.token, fixture.context);
        assert.ok(
          control.keyId === fixture.keyId &&
            control.subject.issuer === fixture.subject.issuer &&
            control.subject.subject === fixture.subject.subject &&
            control.subject.tenant?.tenantId === fixture.subject.tenant?.tenantId &&
            control.scopes.length === 1 &&
            control.scopes[0] === 'orders.read',
          'The owned positive credential control failed',
        );
      }
      const before = await totalAttempts(),
        calls = {},
        providerTiming = diagnosticMode ? createApiKeyProviderTimingCapture() : undefined;
      // The privacy key is independent of every provider key and unique to this profile.
      const comparisonKey = randomBytes(32),
        identify = credentialIdentifier(Buffer.from(comparisonKey));
      const result = await new Promise((resolve, reject) => {
        let result,
          failed = false,
          stage = 'startup',
          noise = 0;
        const child = fork(fileURLToPath(new URL('./apikey-worker.mjs', import.meta.url)), [], {
          stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
          serialization: 'advanced',
          execArgv: [],
          env: {
            ARKENIVA_APIKEY_BENCH_WORKER: JSON.stringify({
              mode,
              collector,
              ...(denied ? { denied: true } : {}),
              ...(calibrationRate !== undefined ? { calibrationRate } : {}),
            }),
          },
        });
        currentChild = child;
        currentChildClosed = new Promise((resolveClosed) => child.once('close', resolveClosed));
        const watchdog = setTimeout(() => {
          child.kill('SIGKILL');
          reject(new Error('Credential benchmark worker timed out'));
        }, workerTimeoutMs);
        for (const stream of [child.stdout, child.stderr])
          stream.on('data', (chunk) => {
            noise += chunk.length;
            if (noise > 1048576) child.kill('SIGKILL');
          });
        child.on('message', (message) => {
          if (message.type === 'ready')
            child.send({
              type: 'initialize',
              fixture: { ...fixture, token: submitted },
              comparisonKey,
            });
          else if (message.type === 'cancel') controllers.get(message.id)?.abort();
          else if (message.type === 'rpc') {
            try {
              assert.ok(
                Number.isSafeInteger(message.id) &&
                  message.id > 0 &&
                  !controllers.has(message.id) &&
                  controllers.size < 1,
              );
              assert.ok(
                providerMethods.has(message.method) &&
                  Array.isArray(message.args) &&
                  Buffer.byteLength(JSON.stringify(message.args)) <= 65536,
              );
              assert.ok(
                Number.isSafeInteger(message.timeoutMs) &&
                  message.timeoutMs > 0 &&
                  message.timeoutMs <= 5000,
              );
              if (message.method === 'hmac.verify') guard.verifyInput(message.args[1]);
              const controller = new AbortController();
              controllers.set(message.id, controller);
              calls[message.method] = (calls[message.method] ?? 0) + 1;
              const timer = setTimeout(() => controller.abort(), message.timeoutMs);
              const task = Promise.resolve()
                .then(() => {
                  const invoke = () =>
                    providerMethods.get(message.method)(...message.args, {
                      signal: controller.signal,
                      timeoutMs: message.timeoutMs,
                    });
                  return providerTiming
                    ? providerTiming.measure(message.id, message.method, invoke)
                    : invoke();
                })
                .then(
                  (result) => {
                    if (child.connected) child.send({ type: 'rpc-result', id: message.id, result });
                  },
                  () => {
                    if (child.connected)
                      child.send({ type: 'rpc-result', id: message.id, failed: true });
                  },
                )
                .finally(() => {
                  clearTimeout(timer);
                  controllers.delete(message.id);
                  tasks.delete(task);
                });
              tasks.add(task);
            } catch {
              failed = true;
              child.kill('SIGKILL');
            }
          } else if (message.type === 'result') result = message;
          else {
            failed = true;
            if (message.type === 'failed' && ['setup', 'verify', 'flush'].includes(message.stage))
              stage = message.stage;
          }
        });
        child.once('error', () => {
          clearTimeout(watchdog);
          reject(new Error('Credential benchmark worker could not start'));
        });
        child.once('close', (code) => {
          clearTimeout(watchdog);
          currentChild = undefined;
          receiver.closeIdleConnections();
          if (code !== 0 || failed || !result || noise)
            reject(new Error('Credential benchmark worker failed at ' + stage));
          else resolve(result);
        });
      }).finally(() => comparisonKey.fill(0));
      assert.ok(
        Array.isArray(result.fingerprints) && result.fingerprints.includes(identify(fixture.keyId)),
        'Credential privacy corpus does not match the active profile',
      );
      guard.inspect(result.report);

      const providerDiagnostic = providerTiming
        ? {
            diagnosticOnly: true,
            perturbsTiming: true,
            parentProviderWallTimeOnly: true,
            includesBootstrapAndWarmup: true,
            ...providerTiming.snapshot(),
          }
        : undefined;
      if (providerDiagnostic)
        assert.equal(providerDiagnostic.samples.length, result.report.providerCalls);
      try {
        for (const body of capture.bodies) guard.inspect(body);
        assert.equal(result.report.mode, mode);
        assert.equal(result.report.record.offeredRatePerSecond, calibrationRate ?? 25);
        assert.equal(result.report.record.offeredOperations, 50);
        assert.equal(result.report.record.warmupOperations, 5);
        assert.equal(result.report.record.concurrency, 1);
        if (
          result.report.record.completedOperations !== 50 ||
          result.report.record.errors +
            result.report.record.saturationDrops +
            result.report.record.schedulingDrops
        ) {
          await writeFile(
            resolve(directory, 'failure.json'),
            privateCredentialJson(
              { status: 'FAIL', mode, record: result.report.record, providerCalls: calls },
              result.fingerprints,
              identify,
            ),
            { mode: 0o600, flag: 'wx' },
          );
          // A dropped offer cannot conceal failed persistence, privacy or export controls.
          if (calibrationRate !== undefined && result.report.record.errors === 0) {
            const completed = result.report.record.completedOperations + 5;
            assert.deepEqual(calls, {
              'hmac.digest': completed + 2,
              'store.read': completed * 3,
              'store.compareAndSet': completed,
              'hmac.verify': completed,
              'authority.require': completed,
            });
            assert.equal(result.report.providerCalls, 2 + completed * 7);
            assert.equal((await totalAttempts()) - before, completed);
            assert.equal(tasks.size, 0);
            const privateValues = new Set(result.fingerprints);
            assert.equal(
              capture.bodies.reduce(
                (sum, body) => sum + countSensitiveValues(body, privateValues, identify),
                0,
              ),
              0,
              'Rejected calibration diagnostics must contain no sensitive values',
            );
            assert.equal(
              result.report.telemetry.droppedSpans +
                result.report.telemetry.droppedMetrics +
                result.report.telemetry.exportFailures,
              0,
            );
            if (['STANDARD', 'DETAILED'].includes(mode)) {
              assert.ok(capture.requests > 0);
              assert.ok(capture.bodies.some((body) => body.resourceSpans));
              assert.ok(capture.bodies.some((body) => body.resourceMetrics));
            } else assert.equal(capture.requests, 0);
          }
          throw apiKeyOfferedLoadFailure(result.report.record);
        }
        assert.equal(result.report.record.completedOperations, 50);
        assert.ok(result.report.record.elapsedMs >= 50000 / (calibrationRate ?? 25));
        assert.equal(
          result.report.record.errors +
            result.report.record.saturationDrops +
            result.report.record.schedulingDrops,
          0,
        );
        assert.deepEqual(
          calls,
          denied
            ? {
                'hmac.digest': 2,
                'store.read': 110,
                'store.compareAndSet': 55,
                'hmac.verify': 55,
              }
            : {
                'hmac.digest': 57,
                'store.read': 165,
                'store.compareAndSet': 55,
                'hmac.verify': 55,
                'authority.require': 55,
              },
        );
        assert.equal(result.report.providerCalls, denied ? 222 : 387);
        if (denied) {
          assert.equal(result.report.record.deniedOperations, 50);
          assert.equal(result.report.record.denialRate, 1);
          assert.equal(result.report.record.scenarioId, 'apikey.verify-wrong-secret');
          if (['STANDARD', 'DETAILED'].includes(mode))
            assert.ok(
              Number.isFinite(result.report.record.exporterWarmupMs) &&
                result.report.record.exporterWarmupMs >= 0,
            );
          else assert.equal(result.report.record.exporterWarmupMs, null);
        }
        assert.equal((await totalAttempts()) - before, 55);
        assert.equal(tasks.size, 0);
        const privateValues = new Set(result.fingerprints),
          findings = capture.bodies.reduce(
            (sum, body) => sum + countSensitiveValues(body, privateValues, identify),
            0,
          );
        assert.equal(
          findings,
          0,
          'Credential diagnostics must contain no secret, keyed verifier or account binding',
        );
        assert.equal(
          result.report.telemetry.droppedSpans +
            result.report.telemetry.droppedMetrics +
            result.report.telemetry.exportFailures,
          0,
        );
        if (['STANDARD', 'DETAILED'].includes(mode)) {
          assert.ok(capture.requests > 0);
          assert.ok(capture.bodies.some((body) => body.resourceSpans));
          assert.ok(capture.bodies.some((body) => body.resourceMetrics));
        } else assert.equal(capture.requests, 0);
        reports.push({
          ...result.report,
          ...(providerDiagnostic ? { providerDiagnostic } : {}),
          classification: 'FUNCTIONAL_PROBE',
          measured: false,
          timed: result.report.elapsedMs > 0,
          releaseGate: false,
          parentProcessResources: {
            elapsedMs: performance.now() - parentStart,
            cpuDeltaMicros: process.cpuUsage(parentCpu),
            observedBoundaryRssMaximumBytes: Math.max(parentRss, process.memoryUsage().rss),
            providerCalls: calls,
            durableAttemptIncrements: 55,
          },
          diagnosticCapture: {
            requests: capture.requests,
            observedOtlpBodyBytes: capture.bytes,
            repeatedBodyCount: capture.repeatedBodies,
            exportRetries: null,
            sensitiveValueFindings: findings,
          },
        });
      } finally {
        await writeApiKeyObservation(
          directory,
          {
            mode,
            sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], {
              cwd: root,
              encoding: 'utf8',
            }).trim(),
            workingTreeDirty:
              execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
                .length > 0,
            sourceFilesSha256: measuredSources,
            report: {
              ...result.report,
              ...(providerDiagnostic ? { providerDiagnostic } : {}),
              classification: 'FUNCTIONAL_PROBE',
              measured: false,
              timed: result.report.elapsedMs > 0,
              releaseGate: false,
            },
            providerCalls: calls,
          },
          result.fingerprints,
          identify,
        );
      }
      capture.bodies.length = 0;
      capture.digests.clear();
      console.log('Credential verification smoke profile passed: ' + mode);
    }
    assert.deepEqual(
      await hashes(),
      measuredSources,
      'Benchmark source files must remain unchanged during measurement',
    );
    const optional = async (path) => {
      try {
        return (await readFile(path, 'utf8')).trim();
      } catch {
        return null;
      }
    };
    const report = {
      ...(denied ? { positiveCredentialControlBeforeEachProfile: true } : {}),
      scenarioId: diagnosticMode
        ? 'apikey-provider-diagnostic'
        : denied
          ? 'apikey-denial-smoke'
          : calibrationRate !== undefined
            ? 'apikey-calibration-candidate'
            : 'apikey-local-smoke',
      ...(calibrationRate !== undefined
        ? {
            calibrationCandidate: true,
            declaredRatePerSecond: calibrationRate,
            historicalOriginal25RateResultsReclassified: false,
          }
        : {}),
      ...(diagnosticMode ? { diagnosticOnly: true, perturbsTiming: true } : {}),
      sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], {
        cwd: root,
        encoding: 'utf8',
      }).trim(),
      workingTreeDirty:
        execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
          .length > 0,
      sourceFilesSha256: measuredSources,
      startedAt,
      classification: 'FUNCTIONAL_PROBE',
      measured: false,
      timed: reports.some((profile) => profile.elapsedMs > 0),
      releaseGate: false,
      postgresServerVersion: server.version,
      modeOrder: modes,
      orderSeed: diagnosticMode ? null : 193,
      profiles: reports,
      hardware: {
        cpu: cpus()[0]?.model ?? null,
        logicalCpus: cpus().length,
        totalMemoryBytes: totalmem(),
        architecture: arch(),
        platform: platform(),
        kernel: release(),
        governor: await optional('/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'),
        cpuAffinity:
          (await optional('/proc/self/status'))?.match(/^Cpus_allowed_list:\s*(.+)$/m)?.[1] ?? null,
      },
      coverage: {
        corpus:
          'The same ephemeral token, CIDR policy and verified account binding in every isolated process; HMAC keys, actual signed OIDC authority and verified-TLS PostgreSQL remain in the parent fixture',
        baseline:
          'Direct native HMAC/subnet verification through the same complete durable store and trusted authority workflow; no public-adapter input/admission/audit implementation is emulated',
        load: `${calibrationRate ?? 25} fixed offers/second, concurrency one; missed and saturated offers counted without queues or catch-up`,
        timing:
          'Individual verify promises; result conformance validation excluded from latency and included in process resources',
        resources:
          'Worker aggregate including setup/warmup/paced waits/SDK/flush; parent aggregate includes native HMAC, SQL-provider/authority work, IPC validation and OTLP capture over each entire worker lifetime',
        memory:
          '10ms child samples and explicit boundaries; parent RSS boundaries only, not exact transient maxima',
        diagnostics:
          'Actual OTLP JSON retained only in memory for privacy checks; no raw corpus, sensitive fingerprints or collector bodies in the report',
        unsupported: [
          'other-API-key-method-performance',
          'negative-path-timing-comparison',
          'calibrated-load',
          'production-capacity',
          'five-independent-campaigns',
          'one-hour-soak',
          'confidence-intervals',
          'exact-export-retry-counter',
        ],
      },
    };
    guard.inspect(report);
    await writeFile(resolve(directory, 'report.json'), JSON.stringify(report, null, 2) + '\n', {
      mode: 0o600,
      flag: 'wx',
    });
    console.log(
      calibrationRate === undefined
        ? 'All four credential verification smoke profiles passed; releaseGate=false'
        : 'All four declared API-key calibration profiles passed; releaseGate=false',
    );
    return report;
  } finally {
    currentChild?.kill('SIGKILL');
    await currentChildClosed;
    receiver.closeAllConnections();
    await new Promise((resolve) => receiver.close(resolve));
    for (const controller of controllers.values()) controller.abort();
    await Promise.allSettled([...tasks]);
    await backend?.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  await runApiKeyBenchmark();

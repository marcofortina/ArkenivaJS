// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { Server } from 'node:net';
import { Writable } from 'node:stream';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const moduleEntryElapsedMs = performance.now();

function safeCodes(error) {
  const codes = [];
  for (let depth = 0; error && depth < 8; depth++, error = error.cause)
    if (typeof error.code === 'string' && /^(?:EK|ERR)_[A-Z_]{1,64}$/.test(error.code))
      codes.push(error.code);
  return codes;
}

export async function runRoutingStartupWorker(input) {
  const runBegan = performance.now(),
    listened = new Set();
  let listenAttempts = 0,
    listeningEvents = 0,
    closeEvents = 0;
  const originalListen = Server.prototype.listen;
  Server.prototype.listen = function (...args) {
    listenAttempts++;
    listened.add(this);
    this.once('listening', () => {
      listeningEvents++;
    });
    this.once('close', () => {
      closeEvents++;
    });
    return Reflect.apply(originalListen, this, args);
  };
  let stage = 'imports',
    failedStage,
    codes = [],
    service,
    sink,
    stop,
    observed,
    dataset,
    timings = {},
    firstResponse,
    expectedFailureObserved = false,
    cleanupComplete = false,
    providerLoads,
    nativeBindingMapBuildCount,
    compilerObserver,
    compilerAtStartupSettled,
    compilerAfterCleanup,
    compilerObserverRestored = false,
    stateBeforeCleanup,
    stateAfterCleanup,
    logViolations = 0,
    tail = '',
    corpus;
  const memoryEndpoints = {
    beforeDataset: null,
    afterDataset: null,
    afterConfiguration: null,
    afterReady: null,
    afterFirstResponse: null,
    afterCleanup: null,
  };
  let captureMemory;
  let privacy, privateValues;
  try {
    const began = performance.now();
    const [
      { assertStartupCase, startupCorpus, startupDatasetMetadata },
      { prepareStartupNative },
      { routingRequest },
      { observeSessionsParent },
      { routingScalePrivateValues },
      { assertRoutingPrivacy },
      { captureStartupMemory },
      { observeStartupRouterCompilation },
    ] = await Promise.all([
      import('./routing-startup-policy.mjs'),
      import('./routing-startup-native.mjs'),
      import('./routing-workload.mjs'),
      import('./sessions-workload.mjs'),
      import('./routing-scale-corpus.mjs'),
      import('./routing-sustained-fixture.mjs'),
      import('./routing-startup-memory.mjs'),
      import('./routing-startup-compiler.mjs'),
    ]);
    assertStartupCase(input.scenario);
    assert.equal(input.metadata.nodeVersion, process.version);
    privacy = assertRoutingPrivacy;
    privateValues = routingScalePrivateValues(input.fixture);
    captureMemory = captureStartupMemory;
    let libraries;
    if (input.scenario.mode === 'BASELINE') {
      const [{ default: Fastify }, { createRemoteJWKSet, jwtVerify }, { readFile }] =
        await Promise.all([import('fastify'), import('jose'), import('node:fs/promises')]);
      libraries = { Fastify, createRemoteJWKSet, jwtVerify, readFile };
    } else {
      const [core, api, security, logging, routing] = await Promise.all([
        import('@arkenivajs/core'),
        import('@arkenivajs/api'),
        import('@arkenivajs/security'),
        import('@arkenivajs/logging'),
        import('@arkenivajs/tenant-routing'),
      ]);
      libraries = { ...core, ...api, ...security, ...logging, ...routing };
    }
    compilerObserver = observeStartupRouterCompilation();
    timings.applicationImportsMs = performance.now() - began;
    stop = observeSessionsParent();
    memoryEndpoints.beforeDataset = captureMemory();
    stage = 'dataset';
    const constructed = performance.now();
    corpus = startupCorpus(input.fixture, input.scenario);
    dataset = startupDatasetMetadata(corpus);
    timings.datasetConstructionMs = performance.now() - constructed;
    memoryEndpoints.afterDataset = captureMemory();
    const configured = performance.now();
    stage = 'configuration';
    if (input.scenario.mode === 'BASELINE') {
      service = await prepareStartupNative(corpus, input.fixture, libraries);
    } else {
      let loads = 0;
      sink = new Writable({
        write(chunk, _encoding, done) {
          try {
            assert.ok(chunk.length <= 65536);
            const value = tail + chunk.toString('utf8');
            privacy(value, privateValues);
            tail = value.slice(-Math.max(...privateValues.map((item) => item.length)));
          } catch {
            logViolations++;
          }
          done();
        },
      });
      const app = await libraries.createApplication({
        service: { name: 'routing-cold-startup', version: '1.0.0', environment: 'test' },
        http: {
          host: '127.0.0.1',
          port: 0,
          protocol: 'https',
          tls: {
            privateKeyFile: input.fixture.privateKeyFile,
            certificateFile: input.fixture.certificateFile,
          },
        },
        security: {
          issuer: input.fixture.issuer,
          audience: input.fixture.audience,
          algorithms: ['RS256'],
        },
        plugins: [
          libraries.loggingPlugin({ destination: sink }),
          libraries.securityPlugin({
            allowInsecureLoopback: true,
            jwksUrl: input.fixture.issuer + '/keys',
            authorizeTenant: (_identity, tenant) =>
              corpus.tenants.has(tenant) ||
              [input.fixture.otherTenant, input.fixture.emptyTenant].includes(tenant),
          }),
          libraries.apiPlugin({ dependencies: ['security'] }),
          libraries.tenantRoutingPlugin({
            registry: {
              loadSnapshot: async () => {
                loads++;
                return corpus.registry;
              },
            },
            handlers: corpus.handlers,
            authorize: () => true,
            activation: 'startup',
            maxCapabilities: 1,
          }),
        ],
      });
      service = {
        api: app.api,
        start: () => app.start(),
        stop: () => app.stop(),
        state: () => app.state,
        providerLoads: () => loads,
        nativeBindingMapBuildCount: null,
      };
    }
    timings.applicationConfigurationMs = performance.now() - configured;
    memoryEndpoints.afterConfiguration = captureMemory();
    stage = 'start';
    const started = performance.now();
    let startupError;
    try {
      await service.start();
    } catch (error) {
      startupError = error;
    }
    const settled = performance.now();
    compilerAtStartupSettled = compilerObserver.snapshot();
    assert.equal(
      compilerAtStartupSettled.attempted,
      compilerAtStartupSettled.compiled + compilerAtStartupSettled.rejected,
    );
    dataset.measuredCompiledRouteCount = compilerAtStartupSettled.compiled;
    if (input.scenario.snapshot === 'valid') {
      if (startupError) throw startupError;
      timings.startToReadyMs = settled - started;
      timings.startToRejectedMs = null;
      assert.equal(service.state(), 'READY');
      memoryEndpoints.afterReady = captureMemory();
      assert.equal(listenAttempts, 1);
      assert.equal(listeningEvents, 1);
      assert.ok(compilerAtStartupSettled.compiled > 0);
      assert.equal(compilerAtStartupSettled.rejected, 0);
      stage = 'first-authorized-response';
      const requested = performance.now();
      const response = await routingRequest(
        service,
        input.fixture,
        '/api/orders/' + input.fixture.row + '/calculate',
        {
          method: 'POST',
          body: {
            amount: 7,
            tenantHint: input.fixture.otherTenant,
            implementationHint: input.fixture.implementationHint,
          },
        },
      );
      timings.firstAuthorizedResponseMs = performance.now() - requested;
      timings.startToFirstAuthorizedResponseMs = performance.now() - started;
      assert.equal(response.status, 200);
      assert.deepEqual(response.body, { found: true, total: 14 });
      assert.deepEqual(corpus.stats(), {
        north: 1,
        south: 0,
        status: 0,
        denied: 0,
        intermediate: 0,
      });
      firstResponse = { status: 200, actualAuthorizedHandlerCalls: 1, ownerRowVerified: true };
      memoryEndpoints.afterFirstResponse = captureMemory();
      assert.deepEqual(compilerObserver.snapshot(), compilerAtStartupSettled);
    } else {
      assert.ok(startupError, 'Invalid registry startup must reject');
      codes = safeCodes(startupError);
      assert.ok(
        codes.some((code) =>
          ['EK_TROUTE_CONFIG', 'EK_TROUTE_REGISTRY', 'EK_TROUTE_COLLISION'].includes(code),
        ),
        'The actual routing registry validation must cause rejection',
      );
      timings.startToReadyMs = null;
      timings.startToRejectedMs = settled - started;
      timings.firstAuthorizedResponseMs = null;
      timings.startToFirstAuthorizedResponseMs = null;
      assert.equal(listenAttempts, 0);
      assert.equal(listeningEvents, 0);
      assert.deepEqual(corpus.stats(), {
        north: 0,
        south: 0,
        status: 0,
        denied: 0,
        intermediate: 0,
      });
      assert.equal(service.state(), 'CLOSED');
      expectedFailureObserved = true;
    }
    providerLoads = service.providerLoads();
    nativeBindingMapBuildCount = service.nativeBindingMapBuildCount;
    assert.equal(providerLoads, input.scenario.mode === 'BASELINE' ? 0 : 1);
    stage = 'complete';
  } catch (error) {
    failedStage = stage;
    codes = safeCodes(error);
  } finally {
    stateBeforeCleanup = service?.state() ?? null;
    try {
      await service?.stop();
      stateAfterCleanup = service?.state() ?? null;
      assert.equal(stateAfterCleanup, 'CLOSED', 'Startup cleanup must reach the closed state');
      assert.equal(
        closeEvents,
        input.scenario.snapshot === 'valid' ? 1 : 0,
        'Startup cleanup must observe the exact physical close count',
      );
      assert.equal([...listened].filter((server) => server.listening).length, 0);
      assert.equal(logViolations, 0, 'Private input reached the startup log sink');
      compilerAfterCleanup = compilerObserver.snapshot();
      assert.ok(compilerAfterCleanup.attempted >= compilerAtStartupSettled.attempted);
      memoryEndpoints.afterCleanup = captureMemory();
      cleanupComplete = true;
    } catch (error) {
      failedStage ??= 'cleanup';
      codes.push(...safeCodes(error));
    } finally {
      sink?.destroy();
      Server.prototype.listen = originalListen;
      try {
        compilerObserver?.restore();
        compilerObserverRestored = compilerObserver?.isRestored() ?? false;
        assert.ok(
          compilerObserverRestored,
          'Compiler observation did not restore its owned method',
        );
      } catch (error) {
        failedStage ??= 'compiler-observer-cleanup';
        cleanupComplete = false;
        codes.push(...safeCodes(error));
      }
      if (stop) {
        const value = await stop.finishAsync();
        delete value.postgresServerResources;
        observed = {
          ...value,
          scope:
            'Child dataset construction through application cleanup, excluding dependency import and interpreter launch; resources frozen before GC delivery drain',
          limitations:
            'Sampled process peaks are not phase-specific or memory overhead per1000bindings. Supervisor lifetime and parent fixture resources have different nonadditive scopes.',
        };
      }
    }
  }
  const result = {
    ...input.metadata,
    workerPid: process.pid,
    scenario: input.scenario,
    mode: input.scenario.mode,
    startedAt: input.startedAt,
    accepted: failedStage === undefined && cleanupComplete,
    status: 'UNVERIFIED',
    classification: 'FUNCTIONAL_PROBE',
    measured: false,
    timed: true,
    releaseGate: false,
    runIterationCount: 1,
    sampleCount: timings.startToReadyMs !== undefined ? 1 : 0,
    authorizedResponseSampleCount: firstResponse ? 1 : 0,
    expectedFailureObserved,
    failedStage: failedStage ?? null,
    errorCodes: codes,
    timings: {
      ...timings,
      workerModuleEntryElapsedMs: moduleEntryElapsedMs,
      workerRunThroughCleanupMs: performance.now() - runBegan,
    },
    startupBoundary:
      input.scenario.mode === 'BASELINE'
        ? 'Fastify listen call to returned bound address'
        : 'Public application.start call to READY resolution',
    dataset: dataset ?? null,
    memoryEndpoints,
    providerLoads: providerLoads ?? null,
    nativeBindingMapBuildCount: nativeBindingMapBuildCount ?? null,
    routerCompilationObservation: compilerAtStartupSettled ?? null,
    routerCompilationAfterCleanup: compilerAfterCleanup ?? null,
    compilerObserverRestored,
    handlerCounters: corpus?.stats() ?? null,
    firstResponse: firstResponse ?? null,
    nodeListenerObservation: {
      listenAttempts,
      listeningEvents,
      closeEvents,
      remainingListeningServers: [...listened].filter((server) => server.listening).length,
      scope:
        'Actual Node net.Server listen/listening/close calls/events in this otherwise server-free child; active valid controls require one listener',
    },
    stateBeforeCleanup,
    stateAfterCleanup,
    resource: observed ?? null,
    percentiles: null,
    throughput: null,
    errorRate: null,
    queueDropCount: null,
    cpuDelta: observed?.cpuDeltaMicros ?? null,
    rssStatistics: observed
      ? {
          rssBeforeBytes: observed.memoryBytes.rssBefore,
          peakRssBytes: observed.memoryBytes.peakRss,
          meanRssBytes: null,
        }
      : null,
    measurementCoverage: {
      classification: 'one functional startup observation; no distribution or sustained throughput',
      resourceScope: observed?.scope ?? 'not observed',
      cpuUnit: 'microseconds',
      rssScope: 'sampled process before/peak; mean unavailable',
      supervisor: 'Separate complete physical lifecycle; nonadditive with child resource window',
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
    logPrivacyViolations: logViolations,
    cleanupComplete,
    unsupported: {
      osPageCacheCold: null,
      memoryOverheadPer1000Bindings: null,
      startupVariance: null,
      productionColdStart: null,
    },
  };
  privacy?.(result, privateValues);
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runRoutingStartupWorker(input).then(
      (result) => process.send({ ok: true, result }, () => process.disconnect()),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });

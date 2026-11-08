// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { waitForBenchmarkDeadline } from './monotonic-deadline.mjs';
import { createTotpService } from '@arkenivajs/security-totp';
import { createWebAuthnService } from '@arkenivajs/security-webauthn';
import { createTelemetry } from '@arkenivajs/telemetry';
import { createMeter, createJsonlExporter, parseMeteringEvent } from '@arkenivajs/metering';
import { generate } from 'otplib';
import { totpServiceFixture } from '../../examples/postgres/dist-test/integration/totp-service-fixture.js';
import { webAuthnServiceFixture } from '../../examples/postgres/dist-test/integration/webauthn-service-fixture.js';
import { nativeTotpVerification, nativeWebAuthnVerification } from './mfa-native.mjs';
import { quantile } from './http-analysis.mjs';
import { fingerprint, countSensitiveValues } from './mfa-privacy.mjs';
import { observeMfaWindow } from './mfa-resources.mjs';
import { createChallengeStoreScenario } from './mfa-challenge.mjs';
import { mfaOffers, qualifyMfaOffers } from './mfa-load-policy.mjs';

const options = JSON.parse(process.env.ARKENIVA_MFA_WORKER_SETTINGS ?? '{}');
assert.ok(process.send && ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(options.mode));
assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
assert.ok(
  options.offeredRate === undefined ||
    (Number.isSafeInteger(options.offeredRate) &&
      options.offeredRate >= 1 &&
      options.offeredRate <= 20),
);
assert.ok(
  options.scenario === undefined ||
    (options.full &&
      options.offeredRate !== undefined &&
      ['totp.verify', 'webauthn.verify', 'challenge.store'].includes(options.scenario)),
);
assert.ok(!options.full || options.offeredRate === undefined || options.scenario !== undefined);
const active = new Map();
let sequence = 0;
function request(kind, body) {
  const id = ++sequence;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      active.delete(id);
      reject(new Error('Benchmark browser request timed out'));
    }, 10000);
    active.set(id, { resolve, reject, timer });
    process.send({ kind, id, body });
  });
}
process.on('message', (message) => {
  const current = active.get(message?.id);
  if (!current) return;
  active.delete(message.id);
  clearTimeout(current.timer);
  if (message.failed) current.reject(new Error('Benchmark browser request failed'));
  else current.resolve(message.result);
});
const sensitive = new Set();
const remember = (value) => {
  sensitive.add(fingerprint(value));
  return value;
};
const service = { name: 'mfa-benchmark', version: '1.0.0', environment: 'test' };
const enabled = options.mode === 'STANDARD' || options.mode === 'DETAILED';
const records = [];
let totp, webauthn, telemetry, meter;
let stage = 'setup';
try {
  totp = await totpServiceFixture();
  webauthn = await webAuthnServiceFixture(options.origin);
  let totpOwner = await totp.subject({ acr: 'urn:fixture:reauthenticated' });
  totp.approveReauthentication(totpOwner, 'enroll');
  const enrollment = await totp.service.beginEnrollment(totpOwner);
  remember(enrollment.otpauthUri);
  const seed = remember(new URL(enrollment.otpauthUri).searchParams.get('secret'));
  await totp.service.confirmEnrollment(
    totpOwner,
    enrollment.enrollmentId,
    remember(await generate({ secret: seed, epoch: Math.floor(totp.clock() / 1000) })),
  );
  let webOwner = await webauthn.subject({ acr: 'urn:fixture:reauthenticated' });
  webauthn.approveEnrollment(webOwner);
  const ceremony = await webauthn.service.beginRegistration(webOwner);
  const browserRegistration = await request('registration', ceremony);
  const registered = await webauthn.service.finishRegistration(
    webOwner,
    ceremony.ceremonyId,
    browserRegistration,
  );
  remember(registered.credentialId);
  const account = await webauthn.state.getCredential(
    registered.credentialId,
    webauthn.settings.rpId,
  );
  remember(account.userHandle);
  await request('counterless', { credentialId: registered.credentialId });
  // Owned fixture bootstrap models a device whose lifetime counter is absent; production counters never reset.
  await webauthn.app.sql.execute('main', {
    text: `UPDATE ${webauthn.schema}.mfa_webauthn_credentials SET counter=0,state_version=gen_random_uuid() WHERE credential_id=:id`,
    bindings: { id: registered.credentialId },
  });
  const providers = [totp.settings, webauthn.settings].flatMap((settings) =>
    ['stateStore', 'rateLimitStore', 'evidenceStore', 'subjectAuthority', 'secretProtector']
      .filter((name) => settings[name])
      .flatMap((name) =>
        Object.entries(settings[name])
          .filter(([, value]) => typeof value === 'function')
          .map(([method]) => name + '.' + method),
      ),
  );
  telemetry = createTelemetry({
    service,
    mode: enabled ? (options.mode === 'DETAILED' ? 'detailed' : 'standard') : 'off',
    samplingRatio: options.mode === 'DETAILED' ? 1 : 0.1,
    ...(enabled ? { endpoint: options.collector, allowInsecureLoopback: true } : {}),
    exportIntervalMs: 1000,
    exportTimeoutMs: 1000,
    spanQueueCapacity: 2048,
    labelValues: {
      operation: [...new Set(['totp.verify', 'webauthn.verify', 'challenge.store', ...providers])],
    },
  });
  let exportAttempts = 0,
    exporterRetries = 0;
  const exportedBatches = new Set();
  const fileExporter = enabled
    ? await createJsonlExporter({
        workspace: options.directory,
        path: 'metering.jsonl',
        maxFileBytes: 134217728,
      })
    : undefined;
  const exporter = fileExporter
    ? {
        kind: fileExporter.kind,
        async export(events, operation) {
          const batch = fingerprint(JSON.stringify(events.map((event) => event.eventId)));
          if (exportedBatches.has(batch)) exporterRetries++;
          else {
            assert.ok(exportedBatches.size < 20000, 'Benchmark batch observation capacity reached');
            exportedBatches.add(batch);
          }
          exportAttempts++;
          return fileExporter.export(events, operation);
        },
        close: (operation) => fileExporter.close(operation),
      }
    : undefined;
  meter = createMeter({
    service,
    auth: {
      isVerifiedTenant: (value) =>
        totp.auth.isVerifiedTenant(value) || webauthn.auth.isVerifiedTenant(value),
    },
    enabled,
    ...(exporter ? { exporter } : {}),
    telemetry,
    currentTraceId: () => telemetry.currentTraceId(),
    usageDefinitions: { 'mfa.operations': 'operations' },
    queueCapacity: 2048,
  });
  const instrument = (settings) => {
    if (options.mode !== 'DETAILED') return settings;
    const result = { ...settings };
    for (const name of [
      'stateStore',
      'rateLimitStore',
      'evidenceStore',
      'subjectAuthority',
      'secretProtector',
    ]) {
      if (!settings[name]) continue;
      result[name] = Object.fromEntries(
        Object.entries(settings[name]).map(([method, value]) => [
          method,
          typeof value === 'function'
            ? (...args) =>
                telemetry.withSpan('mfa.provider', () => value.apply(settings[name], args), {
                  attributes: { operation: name + '.' + method },
                })
            : value,
        ]),
      );
    }
    return result;
  };
  const totpSettings = instrument(totp.settings),
    webSettings = instrument(webauthn.settings);
  const totpService = createTotpService(totpSettings),
    webService = createWebAuthnService(webSettings);
  const totpReference = { ...totp, settings: totpSettings },
    webReference = { ...webauthn, settings: webSettings };
  let enqueueSamples;
  const observe = async (operation, owner, fn) => {
    const work = async () => {
      const result = await fn();
      if (typeof result?.evidenceId === 'string') remember(result.evidenceId);
      return result;
    };
    if (!enabled) return work();
    return telemetry.withSpan(
      'mfa.operation',
      async () => {
        const session = meter.start({ tenant: owner.tenant, operation });
        return meter.run(session, async () => {
          let status = 'error';
          try {
            session.recordOperation('mfa.operations');
            const result = await work();
            status = 'ok';
            return result;
          } finally {
            const began = performance.now();
            const receipt = session.end(status);
            enqueueSamples?.push(performance.now() - began);
            assert.equal(receipt.accepted, true, 'The observed metering event must be enqueued');
          }
        });
      },
      { attributes: { operation } },
    );
  };
  const scenarios = [
    {
      id: 'totp.verify',
      async prepare(index) {
        totp.setTime(totp.clock() + 30000);
        if (index % 5 === 0) totpOwner = await totp.subject();
        const code = remember(
          await generate({ secret: seed, epoch: Math.floor(totp.clock() / 1000) }),
        );
        return {
          owner: totpOwner,
          bytes: 6,
          rejectForged: () =>
            options.mode === 'BASELINE'
              ? nativeTotpVerification(totpReference, { ...totpOwner }, code)
              : totpService.verify({ ...totpOwner }, code),
          call: () =>
            options.mode === 'BASELINE'
              ? nativeTotpVerification(totpReference, totpOwner, code)
              : totpService.verify(totpOwner, code),
        };
      },
    },
    {
      id: 'webauthn.verify',
      async prepare(index) {
        if (index % 5 === 0) {
          webauthn.setTime(webauthn.clock() + 60000);
          webOwner = await webauthn.subject();
        }
        const ceremony = await webauthn.service.beginAuthentication(webOwner);
        remember(ceremony.ceremonyId);
        remember(ceremony.optionsJSON.challenge);
        const response = await request('authentication', ceremony);
        remember(response.response.signature);
        remember(response.response.clientDataJSON);
        remember(response.response.authenticatorData);
        return {
          owner: webOwner,
          bytes: Buffer.byteLength(JSON.stringify(response)),
          rejectForged: () =>
            options.mode === 'BASELINE'
              ? nativeWebAuthnVerification(webReference, { ...webOwner }, ceremony, response)
              : webService.finishAuthentication({ ...webOwner }, ceremony.ceremonyId, response),
          call: () =>
            options.mode === 'BASELINE'
              ? nativeWebAuthnVerification(webReference, webOwner, ceremony, response)
              : webService.finishAuthentication(webOwner, ceremony.ceremonyId, response),
        };
      },
    },
    createChallengeStoreScenario(webauthn, webSettings.stateStore, webOwner, remember),
  ];
  for (const scenario of scenarios.filter(
    (entry) => options.scenario === undefined || entry.id === options.scenario,
  )) {
    stage = scenario.id;
    const preflight = await scenario.prepare(0);
    if (preflight.rejectForged) await assert.rejects(preflight.rejectForged());
    await observe(scenario.id, preflight.owner, preflight.call);
    if (preflight.claimAgain) assert.equal(await preflight.claimAgain(), null);
    else await assert.rejects(preflight.call());
    let index = 0;
    const warmupStarted = performance.now();
    if (options.full && options.offeredRate !== undefined) {
      const warmup = await mfaOffers(
        async () => {
          const input = await scenario.prepare(index++);
          await observe(scenario.id, input.owner, input.call);
        },
        options.offeredRate,
        undefined,
        60,
      );
      const observation = {
        scenarioId: scenario.id,
        mode: options.mode,
        ...warmup,
        validation: 'UNVERIFIED',
        releaseGate: false,
      };
      assert.equal(countSensitiveValues(observation, sensitive), 0);
      await writeFile(
        join(options.directory, scenario.id + '-offered-warmup-observations.json'),
        JSON.stringify(observation, null, 2) + '\n',
        { mode: 0o600, flag: 'wx' },
      );
      qualifyMfaOffers(warmup, options.offeredRate, 60);
    } else
      do {
        const input = await scenario.prepare(index++);
        const due = warmupStarted + (index - 1) * 50;
        if (performance.now() < due) await waitForBenchmarkDeadline(due);
        await observe(scenario.id, input.owner, input.call);
      } while (options.full ? performance.now() - warmupStarted < 60000 : index < 2);
    await meter.flush();
    await telemetry.flush();
    const warmupElapsedMs = performance.now() - warmupStarted;
    const attemptsBefore = exportAttempts,
      retriesBefore = exporterRetries;
    const meterBefore = meter.stats(),
      telemetryBefore = telemetry.stats();
    const resourceWindow = observeMfaWindow(),
      start = resourceWindow.start;
    const samples = [],
      enqueue = [];
    let bytes = 0,
      late = 0,
      errors = 0,
      resource;
    enqueueSamples = enqueue;
    let completed = 0,
      offeredLoad;
    const warmupCount = index;
    try {
      if (options.offeredRate !== undefined) {
        offeredLoad = await mfaOffers(
          async () => {
            const input = await scenario.prepare(index++);
            const began = performance.now();
            try {
              await observe(scenario.id, input.owner, input.call);
            } finally {
              samples.push(performance.now() - began);
              bytes += input.bytes;
              completed++;
            }
          },
          options.offeredRate,
          undefined,
          options.full ? 180 : 4,
        );
        errors = offeredLoad.errors;
      } else
        do {
          const due = start + (completed * 1000) / 20;
          const input = await scenario.prepare(index++);
          const wait = due - performance.now();
          if (wait > 0) await waitForBenchmarkDeadline(due);
          else if (-wait > 50) late++;
          const began = performance.now();
          try {
            await observe(scenario.id, input.owner, input.call);
          } catch {
            errors++;
          }
          samples.push(performance.now() - began);
          bytes += input.bytes;
          completed++;
        } while (options.full ? performance.now() - start < 180000 : completed < 20);
    } finally {
      enqueueSamples = undefined;
      resource = await resourceWindow.finishAsync();
    }
    const { elapsedMs, cpuDeltaMicros: cpuDelta, memory } = resource;
    const flushStart = performance.now();
    await meter.flush();
    await telemetry.flush();
    const afterMeter = meter.stats(),
      afterTelemetry = telemetry.stats();
    const difference = (after, before) =>
      Object.fromEntries(Object.keys(after).map((key) => [key, after[key] - (before[key] ?? 0)]));
    const rss = memory.map((value) => value.rss),
      heap = memory.map((value) => value.heapUsed);
    records.push({
      scenarioId: scenario.id,
      mode: options.mode,
      classification: options.full ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      measured: Boolean(options.full),
      timed: samples.length > 0 || elapsedMs > 0,
      releaseGate: false,
      startedAt: new Date(performance.timeOrigin + start).toISOString(),
      sampleCount: completed,
      warmupCount: options.offeredRate === undefined ? index - completed : warmupCount,
      warmupElapsedMs,
      runIterationCount: 1,
      latencyMs: {
        p50: samples.length ? quantile(samples, 0.5) : null,
        p95: samples.length ? quantile(samples, 0.95) : null,
        p99: samples.length ? quantile(samples, 0.99) : null,
        max: samples.length ? Math.max(...samples) : null,
      },
      rawLatencyMs: samples,
      throughputOpsPerSecond: completed / (elapsedMs / 1000),
      elapsedMs,
      loadProfile: offeredLoad
        ? {
            offeredOpsPerSecond: options.offeredRate,
            pacingTargetOpsPerSecond: options.offeredRate,
            schedulingModel: 'fixed-offers-no-queue-preparation-and-verification',
            overduePolicy: 'Discard late or saturated slots without queueing or replay',
            concurrency: 1,
            applicationInputBytes: bytes,
            ...offeredLoad,
          }
        : {
            offeredOpsPerSecond: null,
            pacingTargetOpsPerSecond: 20,
            schedulingModel: 'serial-preparation-and-verification',
            overduePolicy: 'Retain overdue operations and await each verification serially',
            schedulingDrops: null,
            saturationDrops: null,
            concurrency: 1,
            latePreparations: late,
            applicationInputBytes: bytes,
          },
      errors,
      errorRate: completed ? errors / completed : null,
      cpuDeltaMicros: cpuDelta,
      cpuSecondsPer1000Operations: completed
        ? (cpuDelta.user + cpuDelta.system) / 1000 / completed
        : null,
      rssBytes: {
        mean: rss.reduce((a, b) => a + b) / rss.length,
        max: Math.max(...rss),
        samples: rss.length,
      },
      heapBytes: { mean: heap.reduce((a, b) => a + b) / heap.length, max: Math.max(...heap) },
      eventLoop: resource.eventLoop,
      gc: resource.gc,
      gcDelivery: resource.gcDelivery,
      exportFlushMs: performance.now() - flushStart,
      meter: difference(afterMeter, meterBefore),
      exporterAttempts: enabled ? exportAttempts - attemptsBefore : null,
      exporterRetries: enabled ? exporterRetries - retriesBefore : null,
      telemetry: difference(afterTelemetry, telemetryBefore),
      enqueueLatencyMs: enqueue.length
        ? {
            p50: quantile(enqueue, 0.5),
            p95: quantile(enqueue, 0.95),
            p99: quantile(enqueue, 0.99),
          }
        : null,
      pool: { totp: totp.app.sql.stats('main'), webauthn: webauthn.app.sql.stats('main') },
      measurementCoverage: {
        verificationLatencyExcludesInputPreparation: true,
        processCpuIncludesPreparationAndAsyncExport: true,
        fixedOfferCapacity: offeredLoad
          ? 'Independent monotonic offered window; input preparation and verification share concurrency one; late and saturated slots are discarded and counted'
          : 'Unavailable; input preparation and verification are awaited serially and overdue operations are retained',
        gcDeliveryDrainExcludedFromResources: true,
        quotaClock:
          'Trusted test clock advances between proofs/batches; throughput is not a production per-account quota',
        stateBaseline:
          scenario.id === 'challenge.store'
            ? 'Same shared state SPI in all modes; native SQL adapter overhead is measured separately'
            : 'Direct upstream verifier, equivalent valid-fixture lifecycle and identical backing SQL providers',
        enqueueLatency: enabled
          ? 'Observed synchronous MeterSession.end duration'
          : 'Disabled; no event enqueued',
        retries: 'Observed exporter batch attempts by opaque event-ID digest; no factor retry',
        dedicatedRunner: false,
      },
    });
    if (offeredLoad) {
      const observation = { ...records.at(-1), validation: 'UNVERIFIED', releaseGate: false };
      assert.equal(countSensitiveValues(observation, sensitive), 0);
      await writeFile(
        join(options.directory, scenario.id + '-offered-observations.json'),
        JSON.stringify(observation, null, 2) + '\n',
        { mode: 0o600, flag: 'wx' },
      );
      qualifyMfaOffers(offeredLoad, options.offeredRate, options.full ? 180 : 4);
    }
    assert.equal(errors, 0, 'MFA benchmark operations must succeed');
    assert.equal(afterMeter.dropped, 0);
    assert.equal(afterMeter.failedExports, 0);
    assert.equal(afterTelemetry.droppedSpans, 0);
    assert.equal(afterTelemetry.droppedMetrics, 0);
    assert.equal(afterTelemetry.exportFailures, 0);
  }
  await meter.flush();
  await telemetry.flush();
  if (enabled) {
    const data = await readFile(join(options.directory, 'metering.jsonl'), 'utf8');
    const events = data
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => parseMeteringEvent(JSON.parse(line)));
    assert.equal(events.length, meter.stats().exported);
    assert.equal(
      countSensitiveValues(events, sensitive),
      0,
      'Metering must contain no factor or ceremony material',
    );
  }
  const privacy = await request('privacy', { fingerprints: [...sensitive] });
  assert.equal(privacy.leaks, 0, 'OTLP must contain no factor or ceremony material');
  const serverVersion = await webauthn.app.sql.queryOne('main', { text: 'SHOW server_version' });
  await writeFile(
    join(options.directory, 'results.json'),
    JSON.stringify(
      {
        mode: options.mode,
        classification: options.full ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: Boolean(options.full),
        timed: records.some((record) => record.timed),
        releaseGate: false,
        records,
        environment: {
          postgres: serverVersion.server_version,
          clockEnvironment: 'test',
          browser: options.browser,
        },
        privacy,
        meter: meter.stats(),
        telemetry: telemetry.stats(),
      },
      null,
      2,
    ) + '\n',
    { mode: 0o600 },
  );
  process.send({ kind: 'done', records: records.length });
} catch (error) {
  process.send?.({
    kind: 'failed',
    stage,
    frames: error instanceof Error ? error.stack?.split('\n').slice(1, 4) : [],
  });
  process.exitCode = 1;
} finally {
  for (const entry of active.values()) {
    clearTimeout(entry.timer);
    entry.reject(new Error('Benchmark worker closed'));
  }
  try {
    await meter?.close();
  } finally {
    try {
      await telemetry?.close();
    } finally {
      try {
        await totp?.close();
      } finally {
        await webauthn?.close();
      }
    }
  }
  process.disconnect();
}

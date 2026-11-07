// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { csrfExchange, frameworkCsrf, nativeCsrf } from './csrf-workload.mjs';
import { csrfModes, csrfOffers } from './csrf-policy.mjs';
import { observeCsrfWindow } from './csrf-resources.mjs';

async function run(input) {
  assert.ok(csrfModes.includes(input.mode));
  const { fixture } = input;
  assert.match(fixture.endpoint, /^http:\/\/127\.0\.0\.1:[0-9]+\/provider$/);
  const request = async (method, args, options = {}) => {
    const signal = options.signal
      ? AbortSignal.any([options.signal, AbortSignal.timeout(5000)])
      : AbortSignal.timeout(5000);
    const response = await globalThis.fetch(fixture.endpoint, {
      method: 'POST',
      signal,
      headers: { authorization: 'Bearer ' + fixture.bearer, 'content-type': 'application/json' },
      body: JSON.stringify({ method, args }),
      redirect: 'error',
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error('The owned CSRF provider rejected the operation');
    }
    let bytes = 0;
    const chunks = [];
    for await (const chunk of response.body) {
      bytes += chunk.length;
      assert.ok(bytes <= 65536, 'The owned CSRF provider response exceeded capacity');
      chunks.push(chunk);
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8')).result;
  };
  const settings = {
    ...fixture.settings,
    csrfStore: {
      securityLevel: 'test-only',
      operationTimeoutMs: 5000,
      store: {
        ...Object.fromEntries(
          [
            'claimOnce',
            'compareAndSet',
            'atomicBatch',
            'listByOwner',
            'bumpOwnerEpoch',
            'currentOwnerEpoch',
          ].map((name) => [
            name,
            () => {
              throw new Error('The verification-only CSRF bridge cannot mutate durable state');
            },
          ]),
        ),
        read: (namespace, id, options) => request('read', [namespace, id], options),
      },
    },
    csrfHmac: {
      algorithm: 'HMAC-SHA256',
      digest: (domain, parts, ref, options) => request('digest', [domain, parts, ref], options),
      verify() {
        throw new Error('The CSRF comparison does not replace upstream token verification');
      },
    },
    authority: {
      require: (action, hint, context, options) =>
        request('authority', [action, hint, context], options),
    },
    cookieSession: { resolve: (context, options) => request('resolve', [context], options) },
  };
  const enabled = ['STANDARD', 'DETAILED'].includes(input.mode),
    telemetry = enabled
      ? (await import('@arkenivajs/telemetry')).createTelemetry({
          service: { name: 'csrf-comparison', version: '1.0.0', environment: 'test' },
          mode: enabled ? input.mode.toLowerCase() : 'off',
          samplingRatio: input.mode === 'DETAILED' ? 1 : 0.1,
          ...(enabled ? { endpoint: input.endpoint, allowInsecureLoopback: true } : {}),
          exportIntervalMs: 1000,
          exportTimeoutMs: 1000,
          spanQueueCapacity: 2048,
        })
      : undefined;
  let server,
    stage = 'setup',
    measuredResource,
    warmup,
    measured,
    controls = 0,
    finishResource,
    failureCode = null,
    expectedStatus = null,
    observedStatus = null;
  const report = () => ({
    mode: input.mode,
    node: process.version,
    stage,
    warmup,
    measured,
    measuredResource,
    measuredResponseBytes,
    controls,
    effects: server?.effects() ?? null,
    quality: telemetry?.stats() ?? null,
    releaseGate: false,
    diagnostic: { failureCode, expectedStatus, observedStatus },
  });
  let measuredResponseBytes = 0;
  const exchange = async (headers, expected, checkEffects = true) => {
    const before = server.effects(),
      response = await csrfExchange(server, fixture.tls, headers);
    expectedStatus = expected;
    observedStatus = response.status;
    assert.equal(response.status, expected);
    if (expected === 200) assert.deepEqual(JSON.parse(response.body), { ok: true });
    assert.equal(response.tls.authorized, true);
    assert.equal(response.tls.protocol, 'TLSv1.3');
    assert.equal(response.headers['x-content-type-options'], 'nosniff');
    assert.equal(response.headers['referrer-policy'], 'no-referrer');
    if (checkEffects) assert.equal(server.effects(), before + (expected === 200 ? 1 : 0));
    if (stage === 'measurement') measuredResponseBytes += Buffer.byteLength(response.body);
    return response;
  };
  try {
    server =
      input.mode === 'BASELINE'
        ? await nativeCsrf(settings, fixture.tls)
        : await frameworkCsrf(settings, fixture.tls, enabled ? telemetry : undefined);
    stage = 'provider-reset';
    await request('reset', []);
    stage = 'control-accepted';
    await exchange(fixture.headers, 200);
    controls++;
    for (const headers of [
      { ...fixture.headers, 'x-csrf-token': '' },
      { ...fixture.headers, cookie: fixture.missingCookie },
      { ...fixture.headers, origin: 'https://foreign.fixture.invalid' },
      { ...fixture.headers, origin: 'https://app.fixture.invalid.evil.invalid' },
      { ...fixture.headers, 'x-csrf-token': fixture.headers['x-csrf-token'] + 'x' },
      { ...fixture.headers, cookie: fixture.foreignCookie },
    ].entries()) {
      stage = 'control-denied-' + headers[0];
      await exchange(headers[1], 403);
      controls++;
    }
    stage = 'control-recovery';
    await exchange(fixture.headers, 200);
    controls++;
    stage = 'warmup';
    warmup = await csrfOffers(
      () => exchange(fixture.headers, 200, false),
      input.rate,
      input.warmupSeconds,
      input.concurrency,
    );
    stage = 'measurement';
    const startedAt = new Date().toISOString();
    finishResource = observeCsrfWindow();
    measured = await csrfOffers(
      () => exchange(fixture.headers, 200, false),
      input.rate,
      input.measuredSeconds,
      input.concurrency,
    );
    measured.startedAt = startedAt;
    const finish = finishResource;
    finishResource = undefined;
    measuredResource = await finish.finishAsync();
    stage = 'revocation';
    await request('revoke', []);
    await exchange(fixture.headers, 403);
    controls++;
    assert.equal(server.effects(), warmup.completed + measured.completed + 2);
    stage = 'flush';
    await telemetry?.flush();
    stage = 'complete';
    return { ok: true, report: report() };
  } catch (error) {
    failureCode = [
      'ERR_ASSERTION',
      'EK_HTTP_CSRF',
      'EK_TIMEOUT',
      'EK_ABORTED',
      'ERR_TLS_CERT_ALTNAME_INVALID',
      'DEPTH_ZERO_SELF_SIGNED_CERT',
    ].includes(error?.code)
      ? error.code
      : 'other';
    if (finishResource) {
      const finish = finishResource;
      measuredResource = await finish.finishAsync();
    }
    return { ok: false, report: report() };
  } finally {
    try {
      await server?.close();
    } finally {
      await telemetry?.close();
    }
  }
}

process.once('message', async (input) => {
  let message;
  try {
    message = await run(input);
  } catch {
    message = {
      ok: false,
      report: { mode: input.mode, stage: 'initialization', releaseGate: false },
    };
  }
  process.send(message, () => process.disconnect());
});

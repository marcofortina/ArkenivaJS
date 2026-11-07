// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { spidSamlModes, spidSamlOffers } from './italian-spid-saml-policy.mjs';
import {
  nativeItalianSpidSaml,
  italianSpidSamlFramework,
  bindItalianSpidSaml,
  italianSpidSamlCycle,
  verifyItalianSpidSaml,
  observeItalianSpidSaml,
} from './italian-spid-saml-workload.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import { recordItalianEidFailure } from './italian-eid-workload.mjs';

async function run(input) {
  assert.ok(spidSamlModes.includes(input.mode));
  assert.equal(input.fixture.protocol, 'saml2');
  let app,
    service,
    dispose,
    unbind,
    telemetry,
    verification,
    warmup,
    measured,
    measuredResource,
    independent,
    diagnostic;
  const resourceOwnership = { finish: undefined };
  let stage = 'setup',
    logBytes = 0,
    logFailure = false;
  const sink = new Writable({
    write(chunk, _encoding, done) {
      logBytes += chunk.length;
      if (
        [
          input.fixture.bearer,
          input.fixture.origin,
          'owned-upstream-subject',
          'owned-canonical-subject',
          'owned-tenant',
        ].some((value) => chunk.includes(value)) ||
        /SAMLResponse|SAMLRequest|<saml|-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(
          chunk.toString('utf8'),
        )
      )
        done(new Error('Private SAML material reached the comparison log'));
      else done();
    },
  });
  sink.on('error', () => {
    logFailure = true;
  });
  const report = () => ({
    mode: input.mode,
    nodeVersion: process.version,
    stage,
    verification,
    warmup,
    measured,
    measuredResource,
    independent,
    diagnostic,
    quality: telemetry?.stats() ?? null,
    logBytes,
    logFailure,
    releaseGate: false,
  });
  try {
    if (input.mode === 'BASELINE') service = await nativeItalianSpidSaml(input.fixture);
    else {
      const { createApplication } = await import('@arkenivajs/core'),
        { loggingPlugin } = await import('@arkenivajs/logging'),
        configuration = await italianSpidSamlFramework(input.fixture, input.mode),
        enabled = ['STANDARD', 'DETAILED'].includes(input.mode),
        plugins = [
          loggingPlugin({ destination: sink }),
          ...configuration.plugins,
          configuration.plugin,
        ];
      dispose = configuration.dispose;
      if (enabled)
        plugins.push(
          (await import('@arkenivajs/telemetry')).telemetryPlugin({
            endpoint: input.endpoint,
            allowInsecureLoopback: true,
            exportIntervalMs: 1000,
            exportTimeoutMs: 1000,
            spanQueueCapacity: 2048,
          }),
        );
      app = await createApplication({
        service: { name: 'italian-spid-saml-comparison', version: '1.0.0', environment: 'test' },
        security: configuration.security,
        ...(enabled
          ? {
              telemetry: {
                mode: input.mode.toLowerCase(),
                samplingRatio: input.mode === 'STANDARD' ? 0.1 : 1,
              },
            }
          : {}),
        plugins,
      });
      configuration.configure(app);
      await app.start();
      service = app.resolve(configuration.key);
      if (enabled) telemetry = app.telemetry;
    }
    unbind = await bindItalianSpidSaml(service, input.fixture, input.mode);
    stage = 'controls';
    verification = await verifyItalianSpidSaml(service);
    stage = 'warmup';
    warmup = await spidSamlOffers(
      () => italianSpidSamlCycle(service),
      input.rate,
      input.warmupSeconds,
      input.concurrency,
    );
    stage = 'measurement';
    resourceOwnership.finish = observeSessionsParent();
    measured = await spidSamlOffers(
      () => italianSpidSamlCycle(service),
      input.rate,
      input.measuredSeconds,
      input.concurrency,
    );
    const finishedWindow = resourceOwnership.finish;
    resourceOwnership.finish = undefined;
    measuredResource = {
      ...(await finishedWindow.finishAsync()),
      scope:
        'Worker steady measurement interval only: native SAML protocol client or public SPID capability; excludes parent registry, signing issuer, external test providers and collector',
      limitations:
        'Sampled process RSS includes native worker threads; parent infrastructure resources are separate',
      postgresServerResources: null,
    };
    stage = 'counters';
    independent = await observeItalianSpidSaml(service);
    const completed = warmup.completed + measured.completed;
    assert.equal(independent.signedRedirects, completed);
    assert.equal(independent.issuedResponses, completed);
    assert.equal(independent.canonicalTokens, input.mode === 'BASELINE' ? 0 : completed);
    assert.equal(independent.providerFailures, 0);
    stage = 'flush';
    await telemetry?.flush();
    assert.equal(logFailure, false);
    stage = 'complete';
    return { ok: true, report: report() };
  } catch (error) {
    if (resourceOwnership.finish) {
      const failedWindow = resourceOwnership.finish;
      resourceOwnership.finish = undefined;
      measuredResource = await failedWindow.finishAsync();
    }
    diagnostic = await recordItalianEidFailure(service, error, stage);
    return { ok: false, report: report() };
  } finally {
    try {
      await app?.stop();
    } finally {
      try {
        if (input.mode === 'BASELINE') await service?.close();
      } finally {
        try {
          await dispose?.();
        } finally {
          unbind?.();
          sink.destroy();
        }
      }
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

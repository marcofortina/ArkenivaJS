// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { startSamlFixture } from '../saml-fixture.mjs';
import { nativeSaml } from '../saml-workload.mjs';
import { prepareSamlAcs } from '../saml-acs-workload.mjs';

test('ACS preparation rejects invalid corpus bounds before provider access', async () => {
  for (const count of [0, 121, 1.5, '3', NaN]) await assert.rejects(prepareSamlAcs({}, {}, count));
});

test('ACS consumes every unique signed response and clears private state after replay rejection', async () => {
  const owner = await startSamlFixture();
  let corpus;
  try {
    corpus = await prepareSamlAcs(nativeSaml(owner.fixture), owner.fixture, 3);
    for (let index = 0; index < 3; index++)
      assert.equal(await corpus.workload.signedPostResponseVerification(), true);
    const result = await corpus.complete(3);
    assert.deepEqual(result, {
      preparedSignedResponses: 3,
      verifiedSignedResponses: 3,
      actualPreparationIdpRequests: 3,
      preparationElapsedMs: result.preparationElapsedMs,
      preparedResponseBytes: result.preparedResponseBytes,
      replayRejected: true,
      tenantHintNotTrusted: true,
      retainedPrivateResponsesAfterCompletion: 0,
      retainedCorrelationIdentifiers: 0,
      activeCallbacks: 0,
      durableReplayStore: false,
    });
    assert.ok(result.preparedResponseBytes > 0 && result.preparedResponseBytes <= 8388608);
    assert.ok(Number.isFinite(result.preparationElapsedMs) && result.preparationElapsedMs > 0);
    assert.doesNotMatch(
      JSON.stringify(result),
      /synthetic-account|SAMLResponse|RelayState|_[a-f0-9]{32}/,
    );
    owner.verify(1);
    await assert.rejects(corpus.workload.signedPostResponseVerification());
    await assert.rejects(corpus.complete(3));
  } finally {
    corpus?.close();
    await owner.close();
  }
});

test('ACS refuses partial consumption, provider failure and forged identity results', async () => {
  const owner = await startSamlFixture();
  try {
    for (const kind of ['partial', 'provider', 'identity', 'tenant']) {
      const native = nativeSaml(owner.fixture),
        service = {
          beginLogin: native.beginLogin,
          async consumeResponse(context, response) {
            if (kind === 'provider') throw new Error('The synthetic ACS provider is unavailable');
            const identity = await native.consumeResponse(context, response);
            if (kind === 'identity') return { ...identity, subject: 'forged-account' };
            if (kind === 'tenant') return { ...identity, claims: { tenant_id: 'trusted' } };
            return identity;
          },
        },
        corpus = await prepareSamlAcs(service, owner.fixture, 1);
      try {
        if (kind !== 'partial')
          await assert.rejects(corpus.workload.signedPostResponseVerification());
        await assert.rejects(corpus.complete(1));
        await assert.rejects(corpus.workload.signedPostResponseVerification());
      } finally {
        corpus.close();
      }
    }
  } finally {
    await owner.close();
  }
});

test('Concurrent or late ACS completion cannot restore a retired corpus', async () => {
  const owner = await startSamlFixture();
  let corpus, release;
  try {
    const native = nativeSaml(owner.fixture),
      gate = new Promise((done) => {
        release = done;
      });
    let enter;
    const entered = new Promise((done) => {
        enter = done;
      }),
      service = {
        beginLogin: native.beginLogin,
        async consumeResponse(context, response) {
          enter();
          await gate;
          return native.consumeResponse(context, response);
        },
      };
    corpus = await prepareSamlAcs(service, owner.fixture, 2);
    const pending = corpus.workload.signedPostResponseVerification();
    await entered;
    await assert.rejects(corpus.workload.signedPostResponseVerification());
    const rejected = assert.rejects(pending);
    release();
    await rejected;
    await assert.rejects(corpus.complete(2));
    await assert.rejects(corpus.workload.signedPostResponseVerification());
  } finally {
    release?.();
    corpus?.close();
    await owner.close();
  }
});

test('ACS cannot complete for accepted replay, provider outages or exhausted corpora', async () => {
  const owner = await startSamlFixture();
  try {
    for (const kind of ['replay', 'outage', 'non-error-denial', 'exhausted']) {
      const native = nativeSaml(owner.fixture);
      let accepted;
      const service = {
          beginLogin: native.beginLogin,
          async consumeResponse(context, response) {
            if (kind === 'replay' && accepted) return accepted;
            if (kind === 'outage' && accepted)
              throw new Error('The synthetic final replay provider is unavailable');
            if (kind === 'non-error-denial' && accepted)
              return Promise.reject(Object.freeze({ code: 'EK_SAML_REPLAY' }));
            accepted = await native.consumeResponse(context, response);
            return accepted;
          },
        },
        corpus = await prepareSamlAcs(service, owner.fixture, 1);
      try {
        assert.equal(await corpus.workload.signedPostResponseVerification(), true);
        if (kind === 'exhausted')
          await assert.rejects(corpus.workload.signedPostResponseVerification());
        await assert.rejects(corpus.complete(1));
      } finally {
        corpus.close();
      }
    }
  } finally {
    await owner.close();
  }
});

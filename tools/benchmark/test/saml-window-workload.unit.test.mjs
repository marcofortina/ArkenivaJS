// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { startSamlFixture } from '../saml-fixture.mjs';
import {
  nativeSaml,
  prepareSamlRedirect,
  samlRedirectWorkload,
  closeSamlRedirect,
} from '../saml-workload.mjs';
import { samlWindowWorkload } from '../saml-window-workload.mjs';

const records = [
  {
    operation: 'signedRedirectCreation',
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];
async function ownedFixture() {
  const owner = await startSamlFixture();
  return {
    owner,
    fixture: {
      ...owner.fixture,
      checkedWindow: true,
      sampleReturnPath: '/owned-saml-correlation-' + randomBytes(16).toString('hex'),
    },
  };
}

test('Checked SAML callbacks verify actual SDK signatures and clear bounded correlation digests', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => samlWindowWorkload({}, {}, { maxCalls }));
  const { owner, fixture } = await ownedFixture(),
    service = nativeSaml(fixture);
  try {
    prepareSamlRedirect(service, fixture);
    const window = samlWindowWorkload(service, fixture, { maxCalls: 3 }),
      check = window.validate('signedRedirectCreation');
    assert.throws(() => window.validate('foreign'));
    for (let i = 0; i < 3; i++) check(await window.workload.signedRedirectCreation());
    await assert.rejects(window.workload.signedRedirectCreation());
    const result = await window.complete(records);
    assert.equal(result.checkedSignedRedirects, 3);
    assert.equal(result.uniqueCorrelationsVerified, 3);
    assert.equal(result.retainedCorrelationIdentifiers, 0);
    assert.equal(result.retainedCorrelationDigestsAfterCompletion, 0);
    assert.equal(result.activeCallbacks, 0);
    assert.equal(result.actualMeasuredIdpRequests, 0);
    assert.ok(result.signedQueryBytes > 0 && result.requestXmlBytes > 0);
    assert.doesNotMatch(
      JSON.stringify(result),
      /owned-saml-correlation|SAMLRequest|RelayState|AuthnRequest/,
    );
    assert.throws(() => samlRedirectWorkload(service));
    await assert.rejects(window.workload.signedRedirectCreation());
    assert.deepEqual(owner.observations(), { verifiedSignedRequests: 0, signedResponses: 0 });
  } finally {
    closeSamlRedirect(service);
    await owner.close();
    await owner.close();
  }
});

test('Checked SAML rejects actual signed query tampering, duplicate correlation and unvalidated offers', async () => {
  const { owner, fixture } = await ownedFixture(),
    native = nativeSaml(fixture);
  try {
    const original = await native.beginLogin({ returnPath: fixture.sampleReturnPath });
    for (const kind of ['tampered', 'duplicate', 'unchecked']) {
      const service = {
        async beginLogin() {
          if (kind === 'unchecked')
            return native.beginLogin({ returnPath: fixture.sampleReturnPath });
          if (kind === 'duplicate') return original;
          const url = new URL(original.redirectUrl);
          url.searchParams.set('RelayState', 'foreign');
          return { ...original, redirectUrl: url.href };
        },
      };
      prepareSamlRedirect(service, fixture);
      const window = samlWindowWorkload(service, fixture),
        check = window.validate('signedRedirectCreation');
      try {
        if (kind === 'duplicate') {
          check(await window.workload.signedRedirectCreation());
          await assert.rejects(window.workload.signedRedirectCreation());
        } else if (kind === 'tampered')
          await assert.rejects(window.workload.signedRedirectCreation());
        else for (let i = 0; i < 3; i++) await window.workload.signedRedirectCreation();
        await assert.rejects(window.complete(records));
        assert.throws(() => samlRedirectWorkload(service));
      } finally {
        closeSamlRedirect(service);
      }
    }
  } finally {
    await owner.close();
  }
});

test('Late SAML signing completion cannot restore private observation state after failure', async () => {
  const { owner, fixture } = await ownedFixture(),
    native = nativeSaml(fixture);
  let release, enter;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      enter = done;
    });
  const service = {
    async beginLogin() {
      enter();
      await gate;
      return native.beginLogin({ returnPath: fixture.sampleReturnPath });
    },
  };
  prepareSamlRedirect(service, fixture);
  const window = samlWindowWorkload(service, fixture);
  window.validate('signedRedirectCreation');
  const pending = window.workload.signedRedirectCreation();
  try {
    await ready;
    await assert.rejects(window.workload.signedRedirectCreation());
    await assert.rejects(window.complete(records));
  } finally {
    release();
    await assert.rejects(pending);
    closeSamlRedirect(service);
    await owner.close();
  }
  assert.throws(() => samlRedirectWorkload(service));
});

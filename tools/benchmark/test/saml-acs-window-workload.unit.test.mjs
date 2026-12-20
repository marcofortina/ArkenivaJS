// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { startSamlFixture } from '../saml-fixture.mjs';
import { nativeSaml } from '../saml-workload.mjs';
import { samlAcsWindowWorkload } from '../saml-acs-window-workload.mjs';

const operation = 'signedPostRoundTrip',
  records = [{ operation, helperCalls: 2, warmupHelperCalls: 1 }];

test('ACS windows reject invalid observation capacities before provider access', () => {
  for (const maxCalls of [0, 4801, 1.5, '3', NaN])
    assert.throws(() => samlAcsWindowWorkload({}, {}, { maxCalls }));
});

test('Real offered POST exchanges retain separate numeric ACS samples and reject replay', async () => {
  const owner = await startSamlFixture(),
    window = samlAcsWindowWorkload(nativeSaml(owner.fixture), owner.fixture, { maxCalls: 3 });
  try {
    assert.throws(() => window.validate('unknown'));
    const check = window.validate(operation);
    for (let index = 0; index < 3; index++) check(await window.workload[operation]());
    const result = await window.complete(records);
    for (const name of [
      'verifiedSignedExchanges',
      'checkedSignedExchanges',
      'actualOfferedIdpRequests',
    ])
      assert.equal(result[name], 3);
    assert.equal(result.acsVerificationLatencyMs.sampleCount, 2);
    assert.equal(result.acsVerificationLatencyMs.warmupSampleCount, 1);
    const raw = result.acsVerificationLatencyMs.raw;
    assert.equal(raw.length, 2);
    assert.ok(raw.every((value) => Number.isFinite(value) && value >= 0));
    for (const percentile of ['p50', 'p95', 'p99'])
      assert.ok(
        result.acsVerificationLatencyMs[percentile] >= Math.min(...raw) &&
          result.acsVerificationLatencyMs[percentile] <= Math.max(...raw),
      );
    assert.equal(result.maximumPendingPrivateResponses, 1);
    assert.equal(result.privateCorrelationCapacity, 3);
    assert.equal(result.replayRejected, true);
    assert.equal(result.tenantHintNotTrusted, true);
    assert.equal(result.durableReplayStore, false);
    for (const name of [
      'retainedPrivateResponsesAfterCompletion',
      'retainedCorrelationIdentifiers',
      'activeCallbacks',
    ])
      assert.equal(result[name], 0);
    assert.doesNotMatch(
      JSON.stringify(result),
      /synthetic-account|SAMLResponse|RelayState|_[a-f0-9]{32}/,
    );
    owner.verify(1);
    owner.verify(1, 3, { checkedWindow: true });
    assert.throws(() => owner.verify(1, 124));
    assert.throws(() => owner.verify(1, 4804, { checkedWindow: true }));
    assert.throws(() => owner.verify(1, 3, { checkedWindow: 'true' }));
    await assert.rejects(window.workload[operation]());
    await assert.rejects(window.complete(records));
  } finally {
    window.close();
    await owner.close();
  }
});

test('Missing or invalid offered-result validation cannot complete or reopen a POST window', async () => {
  const owner = await startSamlFixture();
  try {
    for (const kind of ['missing', 'invalid']) {
      const window = samlAcsWindowWorkload(nativeSaml(owner.fixture), owner.fixture, {
        maxCalls: 3,
      });
      try {
        const check = window.validate(operation);
        if (kind === 'missing')
          for (let index = 0; index < 3; index++) await window.workload[operation]();
        else {
          await window.workload[operation]();
          assert.throws(() => check(false));
        }
        await assert.rejects(window.complete(records));
        await assert.rejects(window.workload[operation]());
      } finally {
        window.close();
      }
    }
    owner.verify(1, 4, { checkedWindow: true });
  } finally {
    await owner.close();
  }
});

test('POST preparation, provider and forged-identity failures retire the observation window', async () => {
  const owner = await startSamlFixture();
  try {
    for (const kind of ['preparation', 'provider', 'identity', 'tenant']) {
      const native = nativeSaml(owner.fixture),
        window = samlAcsWindowWorkload(
          {
            async beginLogin(context) {
              if (kind === 'preparation')
                throw new Error('The synthetic request provider is unavailable');
              return native.beginLogin(context);
            },
            async consumeResponse(context, response) {
              if (kind === 'provider') throw new Error('The synthetic ACS provider is unavailable');
              const identity = await native.consumeResponse(context, response);
              return kind === 'identity'
                ? { ...identity, subject: 'forged-account' }
                : { ...identity, claims: { tenant_id: 'trusted' } };
            },
          },
          owner.fixture,
          { maxCalls: 3 },
        );
      try {
        window.validate(operation);
        await assert.rejects(window.workload[operation]());
        await assert.rejects(window.complete(records));
        await assert.rejects(window.workload[operation]());
      } finally {
        window.close();
      }
    }
  } finally {
    await owner.close();
  }
});

test('Concurrent and late POST results cannot restore a retired window', async () => {
  const owner = await startSamlFixture();
  let release, window;
  try {
    const native = nativeSaml(owner.fixture),
      gate = new Promise((done) => {
        release = done;
      });
    let enter;
    const entered = new Promise((done) => {
      enter = done;
    });
    window = samlAcsWindowWorkload(
      {
        beginLogin: native.beginLogin,
        async consumeResponse(context, response) {
          enter();
          await gate;
          return native.consumeResponse(context, response);
        },
      },
      owner.fixture,
      { maxCalls: 3 },
    );
    window.validate(operation);
    const pending = window.workload[operation]();
    await entered;
    await assert.rejects(window.workload[operation]());
    const rejected = assert.rejects(pending);
    release();
    await rejected;
    await assert.rejects(window.complete(records));
    await assert.rejects(window.workload[operation]());
  } finally {
    release?.();
    window?.close();
    await owner.close();
  }
});

test('Closing during the final replay check cannot publish retired ACS observations', async () => {
  const owner = await startSamlFixture();
  let release, window;
  try {
    const native = nativeSaml(owner.fixture),
      gate = new Promise((done) => {
        release = done;
      });
    let enter,
      calls = 0;
    const entered = new Promise((done) => {
      enter = done;
    });
    window = samlAcsWindowWorkload(
      {
        beginLogin: native.beginLogin,
        async consumeResponse(context, response) {
          if (++calls === 4) {
            enter();
            await gate;
          }
          return native.consumeResponse(context, response);
        },
      },
      owner.fixture,
      { maxCalls: 3 },
    );
    const check = window.validate(operation);
    for (let index = 0; index < 3; index++) check(await window.workload[operation]());
    const pending = window.complete(records),
      rejected = assert.rejects(pending);
    await entered;
    window.close();
    release();
    await rejected;
    owner.verify(1);
    await assert.rejects(window.workload[operation]());
  } finally {
    release?.();
    window?.close();
    await owner.close();
  }
});

test('Accepted replay, final provider outages and exhausted POST capacities cannot qualify', async () => {
  const owner = await startSamlFixture();
  try {
    for (const kind of ['replay', 'outage', 'capacity']) {
      const native = nativeSaml(owner.fixture);
      let accepted,
        calls = 0;
      const window = samlAcsWindowWorkload(
        {
          beginLogin: native.beginLogin,
          async consumeResponse(context, response) {
            if (++calls > 3) {
              if (kind === 'replay') return accepted;
              if (kind === 'outage') throw new Error('The synthetic replay backend is unavailable');
            }
            accepted = await native.consumeResponse(context, response);
            return accepted;
          },
        },
        owner.fixture,
        { maxCalls: 3 },
      );
      try {
        const check = window.validate(operation);
        for (let index = 0; index < 3; index++) check(await window.workload[operation]());
        if (kind === 'capacity') await assert.rejects(window.workload[operation]());
        await assert.rejects(window.complete(records));
        await assert.rejects(window.workload[operation]());
      } finally {
        window.close();
      }
    }
  } finally {
    await owner.close();
  }
});

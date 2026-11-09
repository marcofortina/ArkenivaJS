// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { oauthWindowWorkload } from '../oauth-window-workload.mjs';
import { verifyOAuth, oauthWorkload, closeOAuthWorkload } from '../oauth-workload.mjs';
import { readPersistedOAuthBudget } from '../oauth-budget-observation.mjs';

const fixture = { audience: 'https://owned-resource.unit.invalid', checkedWindow: true };
const records = [
  {
    operation: 'clientCredentials',
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];

/** Policy-model grants only; real HTTPS/SQL evidence belongs to the dedicated integration test. */
function modelService() {
  let issued = 0;
  return {
    async clientCredentials(audience, scopes) {
      assert.equal(audience, fixture.audience);
      assert.deepEqual(scopes, ['orders.read']);
      return {
        accessToken: 'access.unit_' + issued++,
        tokenType: 'Bearer',
        audience,
        scopes: ['orders.read'],
        expiresAt: new Date(Date.now() + 300000).toISOString(),
      };
    },
  };
}

test('Checked OAuth callback bounds and audit coordinates reject invalid inputs before effects', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => oauthWindowWorkload({}, fixture, { maxCalls }));
  for (const [schema, id] of [
    ['foreign;invalid', 'grant:1'],
    ['security_' + 'a'.repeat(24), 'foreign'],
  ])
    await assert.rejects(readPersistedOAuthBudget({ schema }, id));
});

test('Checked OAuth models validate every grant and release bounded uniqueness digests', async () => {
  const service = modelService();
  await verifyOAuth(service, fixture);
  try {
    const active = oauthWindowWorkload(service, fixture, { maxCalls: 3 }),
      check = active.validate('clientCredentials');
    for (let index = 0; index < 3; index++) check(await active.workload.clientCredentials());
    await assert.rejects(active.workload.clientCredentials());
    const result = await active.complete(records);
    assert.equal(result.checkedMachineGrants, 3);
    assert.equal(result.checkedGrants, 3);
    assert.equal(result.distinctTokens, true);
    for (const field of [
      'retainedGrantBodies',
      'retainedTokenDigestsAfterCompletion',
      'retainedPrivateResultsAfterCompletion',
      'activeCallbacks',
    ])
      assert.equal(result[field], 0);
    assert.doesNotMatch(JSON.stringify(result), /access\./);
    assert.throws(() => oauthWorkload(service, fixture));
    await assert.rejects(active.workload.clientCredentials());
  } finally {
    closeOAuthWorkload(service);
  }
});

test('Checked OAuth callbacks reject duplicate, malformed or unauthorized grant fields immediately', async () => {
  for (const patch of [
    { accessToken: 'access.unit_0' },
    { tokenType: 'Basic' },
    { audience: 'https://foreign.unit.invalid' },
    { scopes: ['admin'] },
    { expiresAt: new Date(0).toISOString() },
    { refreshRef: 'unexpected' },
  ]) {
    const base = modelService();
    let corrupt = false;
    const service = {
      async clientCredentials(...args) {
        const value = await base.clientCredentials(...args);
        return corrupt ? { ...value, ...patch } : value;
      },
    };
    await verifyOAuth(service, fixture);
    try {
      corrupt = true;
      const active = oauthWindowWorkload(service, fixture);
      active.validate('clientCredentials');
      await assert.rejects(active.workload.clientCredentials());
      await assert.rejects(active.complete(records));
      assert.throws(() => oauthWorkload(service, fixture));
    } finally {
      closeOAuthWorkload(service);
    }
  }
});

test('Unchecked OAuth results and late provider completion cannot reopen a closed token lifecycle', async () => {
  const base = modelService();
  let hold = false,
    release,
    entered;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      entered = done;
    }),
    service = {
      async clientCredentials(...args) {
        if (hold) {
          entered();
          await gate;
        }
        return base.clientCredentials(...args);
      },
    };
  await verifyOAuth(service, fixture);
  const active = oauthWindowWorkload(service, fixture);
  active.validate('clientCredentials');
  hold = true;
  const pending = active.workload.clientCredentials();
  try {
    await ready;
    await assert.rejects(active.workload.clientCredentials());
    await assert.rejects(active.complete(records));
  } finally {
    release();
    await assert.rejects(pending);
    closeOAuthWorkload(service);
  }
  assert.throws(() => oauthWorkload(service, fixture));
});

test(
  'Persisted OAuth auditing observes expired rows while normal store reads remain expired',
  { timeout: 30000, skip: process.env.ARKENIVA_POSTGRES_DISPOSABLE !== '1' },
  async () => {
    const { securityStateFixture } =
      await import('../../../examples/postgres/dist-test/integration/security-state-fixture.js');
    const backend = await securityStateFixture(),
      minute = Math.floor(Date.now() / 60000) - 3,
      id = 'grant:' + minute,
      value = {
        kind: 'oauth-budget-v1',
        ownerKey: createHash('sha256').update('arkenivajs.oauth.technical-budget.v1').digest('hex'),
        minute,
        count: 1,
        expiresAt: new Date((minute + 2) * 60000).toISOString(),
      };
    try {
      assert.equal(
        (
          await backend.store.compareAndSet('oauth.budgets.v1', id, null, value, {
            timeoutMs: 5000,
          })
        ).committed,
        true,
      );
      assert.equal(await backend.store.read('oauth.budgets.v1', id, { timeoutMs: 5000 }), null);
      assert.deepEqual(await readPersistedOAuthBudget(backend, id), value);
      assert.equal(await backend.store.read('oauth.budgets.v1', id, { timeoutMs: 5000 }), null);
    } finally {
      await backend.close();
    }
  },
);

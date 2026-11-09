// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as native from 'openid-client';
const workloads = new WeakMap();
export const oauthIterations = 100;
export const oauthWarmupIterations = 20;

export function oauthPorts(fixture) {
  const endpoint = new URL(fixture.endpoint),
    issuer = new URL(fixture.issuer);
  assert.equal(endpoint.protocol, 'http:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert.equal(endpoint.pathname, '/provider');
  assert.equal(endpoint.origin + endpoint.pathname, fixture.endpoint);
  assert.ok(endpoint.port);
  assert.equal(issuer.protocol, 'https:');
  assert.equal(issuer.hostname, '127.0.0.1');
  assert.equal(issuer.origin, fixture.issuer);
  assert.ok(issuer.port);
  const exchange = async (method, args) => {
    const response = await globalThis.fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-owned-provider': fixture.bearer },
      body: JSON.stringify({ method, args }),
      signal: AbortSignal.timeout(5000),
      redirect: 'error',
    });
    assert.equal(response.status, 200);
    const body = await response.text();
    assert.ok(Buffer.byteLength(body) <= 16384);
    return JSON.parse(body).result;
  };
  const deny = async () => {
    throw new Error('The machine grant comparison exposes only durable budget operations');
  };
  return {
    authority: {
      usage: 'test-only',
      require: (action, _hint, context) => exchange('authorize', [action, context]),
    },
    secretProvider: {
      usage: 'test-only',
      async get(reference) {
        const value = await exchange('secret', [reference]);
        return { bytes: Buffer.from(value.encoded, 'base64url'), keyVersion: value.version };
      },
    },
    store: {
      securityLevel: 'test-only',
      read: (namespace, id) => exchange('read', [namespace, id]),
      compareAndSet: (namespace, id, expected, next) =>
        exchange('compareAndSet', [namespace, id, expected, next]),
      ...Object.fromEntries(
        ['claimOnce', 'atomicBatch', 'listByOwner', 'bumpOwnerEpoch', 'currentOwnerEpoch'].map(
          (name) => [name, deny],
        ),
      ),
    },
  };
}

export function oauthSettings(fixture, ports = oauthPorts(fixture)) {
  return {
    clients: [
      {
        id: 'owned',
        issuer: fixture.issuer,
        clientId: fixture.clientId,
        clientSecretRef: 'client',
        redirectUri: fixture.redirectUri,
        allowedAudiences: [fixture.audience],
        allowedScopes: ['orders.read'],
      },
    ],
    secretProvider: ports.secretProvider,
    authority: ports.authority,
    stateStore: { store: ports.store, securityLevel: 'test-only', operationTimeoutMs: 10000 },
    maxStateTtlMs: 300000,
    stateEncryptionKeyRefs: ['enc'],
    stateMacKeyRefs: ['mac'],
    allowInsecureLoopback: true,
  };
}

async function reserve(store) {
  const minute = Math.floor(Date.now() / 60000),
    key = 'grant:' + minute;
  const ownerKey = createHash('sha256')
    .update('arkenivajs.oauth.technical-budget.v1')
    .digest('hex');
  for (let attempt = 0; attempt < 8; attempt++) {
    const previous = await store.read('oauth.budgets.v1', key);
    const count = previous?.count ?? 0;
    assert.ok(Number.isSafeInteger(count) && count >= 0 && count < 1000);
    const receipt = await store.compareAndSet('oauth.budgets.v1', key, previous?.version ?? null, {
      kind: 'oauth-budget-v1',
      ownerKey,
      minute,
      count: count + 1,
      expiresAt: new Date((minute + 2) * 60000).toISOString(),
    });
    if (receipt.committed) return;
  }
  throw new Error('The owned native OAuth budget could not be reserved');
}

/** Native SDK discovery and authenticated grants retain the same actual SQL technical budget. */
export async function nativeOAuth(fixture) {
  const ports = oauthPorts(fixture),
    secret = await ports.secretProvider.get('client');
  let authentication;
  try {
    authentication = native.ClientSecretBasic(secret.bytes.toString('utf8'));
  } finally {
    secret.bytes.fill(0);
  }
  const config = await native.discovery(
    new URL(fixture.issuer),
    fixture.clientId,
    undefined,
    authentication,
  );
  config.timeout = 5;
  return {
    async clientCredentials(audience, scopes) {
      assert.equal(audience, fixture.audience);
      assert.deepEqual(scopes, ['orders.read']);
      await reserve(ports.store);
      await ports.authority.require('oauth.client_credentials', undefined, {
        oauth: { clientId: 'owned', audience, scopes },
      });
      const result = await native.clientCredentialsGrant(config, {
        resource: audience,
        scope: scopes.join(' '),
      });
      assert.equal(result.token_type.toLowerCase(), 'bearer');
      assert.ok(Number.isSafeInteger(result.expires_in) && result.expires_in > 0);
      return {
        accessToken: result.access_token,
        tokenType: 'Bearer',
        expiresAt: new Date(Date.now() + result.expires_in * 1000).toISOString(),
        scopes: result.scope.split(' '),
        audience,
      };
    },
  };
}

/** Check actual opaque machine-grant fields without claiming token introspection. */
export function verifyOAuthGrant(grant, fixture, started, completed) {
  assert.equal(grant.tokenType, 'Bearer');
  assert.match(grant.accessToken, /^access\.[A-Za-z0-9_-]+$/);
  assert.equal(grant.audience, fixture.audience);
  assert.deepEqual([...grant.scopes], ['orders.read']);
  assert.equal(grant.refreshRef, undefined);
  assert.ok(
    Date.parse(grant.expiresAt) >= started + 299000 &&
      Date.parse(grant.expiresAt) <= completed + 301000,
  );
}
const tokenKey = (value, checked) =>
  checked ? createHash('sha256').update(value).digest('hex') : value;

export async function verifyOAuth(service, fixture) {
  const tokens = new Set();
  for (let index = 0; index < 2; index++) {
    const started = Date.now(),
      grant = await service.clientCredentials(fixture.audience, ['orders.read']);
    verifyOAuthGrant(grant, fixture, started, Date.now());
    tokens.add(tokenKey(grant.accessToken, fixture.checkedWindow));
  }
  assert.equal(tokens.size, 2);
  await assert.rejects(service.clientCredentials(fixture.audience, ['unapproved.scope']));
  workloads.set(service, { tokens, grants: [], checked: 0, closed: false });
  return {
    authenticatedMachineGrants: 2,
    distinctTokens: true,
    finiteExpiryVerified: true,
    approvedScopeOnly: true,
    refreshReferenceAbsent: true,
  };
}

/** Only client credentials are timed; interactive PKCE, state and nonce do not apply. */
export function oauthWorkload(service, fixture) {
  const state = workloads.get(service);
  assert.ok(state, 'OAuth machine-grant verification must pass before sampling');
  return {
    async clientCredentials() {
      assert.equal(state.closed, false, 'The OAuth sampling corpus is already complete');
      assert.ok(
        fixture.checkedWindow
          ? state.checked < 4800
          : state.grants.length < oauthIterations + oauthWarmupIterations,
        'The bounded OAuth machine-grant corpus is exhausted',
      );
      const started = Date.now(),
        grant = await service.clientCredentials(fixture.audience, ['orders.read']);
      assert.equal(state.closed, false, 'A completed OAuth corpus cannot retain a late grant');
      const completed = Date.now();
      if (fixture.checkedWindow) {
        verifyOAuthGrant(grant, fixture, started, completed);
        const fingerprint = tokenKey(grant.accessToken, true);
        assert.equal(state.tokens.has(fingerprint), false);
        assert.ok(state.tokens.size < 4802);
        state.tokens.add(fingerprint);
        state.checked++;
        return true;
      }
      state.grants.push({ grant, started, completed });
      return grant;
    },
  };
}

/** Check every returned token privately after timing; issuer/SQL counts remain an independent oracle. */
export function completeOAuthWorkload(service, { fixture, measure, records }) {
  const state = workloads.get(service);
  try {
    assert.ok(state);
    let samples = 0,
      warmup = 0;
    if (measure) {
      assert.equal(records.length, 1);
      const record = records[0];
      assert.equal(record.operation, 'clientCredentials');
      if (fixture.checkedWindow) {
        for (const value of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(value) && value > 0);
        assert.equal(record.sampleCount, record.helperCalls);
      } else {
        assert.equal(record.sampleCount, oauthIterations);
        assert.equal(record.warmupIterations, oauthWarmupIterations);
      }
      assert.equal(
        record.rawLatency.unit,
        fixture.checkedWindow ? 'batch-milliseconds' : 'milliseconds',
      );
      assert.equal(record.rawLatency.values.length, record.sampleCount);
      assert.ok(record.rawLatency.values.every((value) => Number.isFinite(value) && value >= 0));
      samples = record.sampleCount;
      warmup = fixture.checkedWindow ? record.warmupHelperCalls : record.warmupIterations;
    } else assert.deepEqual(records, []);
    assert.equal(
      fixture.checkedWindow ? state.checked : state.grants.length,
      samples + warmup,
      'Actual OAuth grants must reconcile with Tinybench samples and warmup',
    );
    for (const { grant, started, completed } of state.grants) {
      verifyOAuthGrant(grant, fixture, started, completed);
      assert.equal(state.tokens.has(grant.accessToken), false);
      state.tokens.add(grant.accessToken);
    }
    if (fixture.checkedWindow) assert.equal(state.grants.length, 0);
    assert.equal(state.tokens.size, 2 + samples + warmup);
    return {
      sampledGrants: samples,
      warmupGrants: warmup,
      checkedGrants: fixture.checkedWindow ? state.checked : state.grants.length,
      distinctTokens: true,
      approvedScopeAndAudienceOnly: true,
      finiteExpiryVerified: true,
      refreshReferenceAbsent: true,
      ...(fixture.checkedWindow
        ? { retainedGrantBodies: 0, retainedTokenDigestsAfterCompletion: 0 }
        : {}),
    };
  } finally {
    closeOAuthWorkload(service);
  }
}

/** Release private token observations without reopening a completed sampling lifecycle. */
export function closeOAuthWorkload(service) {
  const state = workloads.get(service);
  if (state) {
    state.closed = true;
    state.tokens.clear();
    state.grants.length = 0;
  }
  workloads.delete(service);
}

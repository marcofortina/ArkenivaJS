// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createAuthService } from '@arkenivajs/security';
import { createMeter } from '@arkenivajs/metering';
import { startMfaIssuer } from '../../../examples/postgres/dist-test/integration/mfa-issuer.js';
import { createChallengeStoreScenario } from '../mfa-challenge.mjs';

async function fixture() {
  const issuer = await startMfaIssuer();
  let auth, meter;
  try {
    auth = await createAuthService({
      issuer: issuer.authority,
      audience: 'api://mfa-fixture',
      environment: 'test',
      allowInsecureLoopback: true,
      algorithms: ['RS256'],
      clockToleranceSeconds: 0,
    });
    const events = [];
    meter = createMeter({
      service: { name: 'mfa-challenge-test', version: '1.0.0', environment: 'test' },
      auth,
      exporter: {
        kind: 'jsonl',
        async export(batch) {
          events.push(...batch);
        },
        async close() {},
      },
    });
    const now = Date.now(),
      records = new Map(),
      writes = [],
      claims = [];
    let subjectCalls = 0,
      failSubject = false;
    const value = {
      settings: { rpId: 'localhost' },
      clock: () => now,
      async subject() {
        subjectCalls++;
        if (failSubject) throw new Error('Owned authority is unavailable');
        const identity = await auth.verifyBearer(await issuer.bearer({}, 2));
        return Object.freeze({
          issuer: identity.issuer,
          subject: identity.subject,
          tenant: auth.tenantFrom(identity),
          primarySessionId: identity.claims.sid,
        });
      },
    };
    const stateStore = {
      async createChallenge(record) {
        writes.push(record);
        assert.equal(records.has(record.id), false);
        records.set(record.id, record);
      },
      async claimChallenge(binding) {
        claims.push(binding);
        const record = records.get(binding.id);
        if (!record) return null;
        records.delete(binding.id);
        return record;
      },
    };
    return {
      value,
      auth,
      meter,
      events,
      stateStore,
      writes,
      claims,
      subjectCalls: () => subjectCalls,
      failSubject: () => {
        failSubject = true;
      },
      async close() {
        try {
          await meter.close();
        } finally {
          try {
            await auth.close();
          } finally {
            await issuer.close();
          }
        }
      },
    };
  } catch (error) {
    await meter?.close();
    await auth?.close();
    await issuer.close();
    throw error;
  }
}

test(
  'Challenge batches renew an actually expired signed identity before tenant-scoped metering',
  { timeout: 15000 },
  async () => {
    const f = await fixture();
    try {
      const initial = await f.value.subject(),
        remembered = [],
        scenario = createChallengeStoreScenario(f.value, f.stateStore, initial, (value) => {
          remembered.push(value);
          return value;
        });
      assert.equal(f.auth.isVerifiedTenant(initial.tenant), true);
      const first = await scenario.prepare(1);
      assert.equal(first.owner === initial, true);
      f.meter.start({ tenant: initial.tenant, operation: scenario.id }).end('ok');
      const expiresAt = initial.tenant.identity.claims.exp * 1000;
      await delay(Math.max(0, expiresAt - Date.now()) + 50);
      assert.equal(f.auth.isVerifiedTenant(initial.tenant), false);
      assert.throws(() => f.meter.start({ tenant: initial.tenant, operation: scenario.id }), {
        code: 'EK_TENANT_UNVERIFIED',
      });
      const renewed = await scenario.prepare(5);
      assert.equal(f.auth.isVerifiedTenant(renewed.owner.tenant), true);
      assert.equal(renewed.owner === initial, false);
      assert.equal(f.subjectCalls(), 2);
      const session = f.meter.start({ tenant: renewed.owner.tenant, operation: scenario.id });
      await renewed.call();
      assert.equal(session.end('ok').accepted, true);
      assert.equal(await renewed.claimAgain(), null);
      assert.equal(f.writes.length, 1);
      assert.equal(f.claims.length, 2);
      const record = f.writes[0],
        binding = f.claims[0];
      assert.equal(record.purpose, 'webauthn-authenticate');
      assert.equal(record.issuer, renewed.owner.issuer);
      assert.equal(record.subject, renewed.owner.subject);
      assert.equal(record.tenantId, renewed.owner.tenant.tenantId);
      assert.equal(record.primarySessionId, renewed.owner.primarySessionId);
      assert.equal(record.rpId, f.value.settings.rpId);
      assert.equal(record.createdAt, new Date(f.value.clock()).toISOString());
      assert.equal(record.expiresAt, new Date(f.value.clock() + 300000).toISOString());
      assert.equal(binding.now, record.createdAt);
      assert.equal(remembered.includes(record.id), true);
      assert.match(record.id, /^[A-Za-z0-9_-]{43}$/);
      assert.match(record.challengeDigest, /^[a-f0-9]{64}$/);
      assert.equal(renewed.bytes, Buffer.byteLength(JSON.stringify(record)));
      await f.meter.flush();
      assert.equal(f.events.length, 2);
    } finally {
      await f.close();
    }
  },
);

test(
  'Challenge preparation renews every five cycles and refuses authority failures before state effects',
  { timeout: 15000 },
  async () => {
    const f = await fixture();
    try {
      const initial = await f.value.subject(),
        remembered = [],
        scenario = createChallengeStoreScenario(f.value, f.stateStore, initial, (value) => {
          remembered.push(value);
          return value;
        }),
        first = await scenario.prepare(0);
      assert.equal(first.owner === initial, false);
      assert.equal((await scenario.prepare(1)).owner === first.owner, true);
      assert.equal((await scenario.prepare(4)).owner === first.owner, true);
      const next = await scenario.prepare(5);
      assert.equal(next.owner === first.owner, false);
      assert.equal(f.auth.isVerifiedTenant(next.owner.tenant), true);
      assert.equal(f.subjectCalls(), 3);
      const generated = remembered.length;
      f.failSubject();
      await assert.rejects(scenario.prepare(10), /Owned authority is unavailable/);
      assert.equal(f.subjectCalls(), 4);
      assert.equal(remembered.length, generated);
      assert.equal(f.writes.length, 0);
      assert.equal(f.claims.length, 0);
    } finally {
      await f.close();
    }
  },
);

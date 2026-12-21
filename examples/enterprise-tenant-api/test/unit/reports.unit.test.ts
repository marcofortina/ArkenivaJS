// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { memoryBackend } from '../../src/main.js';
import { exercise, post } from '../../src/fixture.js';

test('Concurrent tenants export their own CSV and only observed bytes enter metering', async () => {
  const { backend, outbox } = memoryBackend();
  const { events, logs } = await exercise(backend, async ({ origin, token }) => {
    for (const path of ['/livez', '/readyz']) {
      const response = await fetch(origin + path);
      assert.equal(response.status, 200);
      await response.arrayBuffer();
    }
    await Promise.all(
      ['north', 'south'].map(async (tenant) => {
        const response = await post(
          origin,
          await token(tenant),
          { id: 'monthly' },
          { 'x-tenant-id': tenant === 'north' ? 'south' : 'north', baggage: 'tenant_id=spoofed' },
        );
        assert.equal(response.status, 200);
        assert.deepEqual(response.body, { accepted: true });
        assert.equal(response.headers.get('cache-control'), 'private, no-store');
        assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
        assert.match(response.headers.get('content-security-policy')!, /frame-ancestors 'none'/);
      }),
    );
  });
  assert.equal(outbox.size, 2);
  assert.equal(events.length, 2);
  for (const [tenant, expected] of [
    ['north', 'id,description\nmonthly,"North, January"\n'],
    ['south', "id,description\nmonthly,'=private-south\n"],
  ] as const) {
    const files = outbox.get(Buffer.from(tenant).toString('hex') + '-monthly.csv');
    assert.deepEqual(files, [Buffer.from(expected)]);
    const event = events.find((value) => value.tenantId === tenant)!;
    assert.equal(event.operation, 'POST /reports');
    assert.equal(event.status, 'ok');
    assert.equal(event.quality.complete, true);
    assert.ok(event.durationMs >= 0);
    assert.equal(event.counters['http.requests']?.value, 1);
    assert.equal(event.counters['reports.accepted']?.value, 1);
    assert.deepEqual(event.counters['reports.csv.bytes'], {
      value: Buffer.byteLength(expected),
      unit: 'bytes',
      source: 'observed',
    });
  }
  assert.doesNotMatch(
    logs + JSON.stringify(events),
    /Bearer |private-south|January|analyst|tenant_id=|auth_time/,
  );
});

test('Reject issuer, scope, tenant and recent MFA failures before data access or trusted usage', async () => {
  const { backend, outbox } = memoryBackend();
  let reads = 0;
  const { events } = await exercise(
    {
      ...backend,
      async read(...args) {
        reads++;
        return backend.read(...args);
      },
    },
    async ({ origin, token }) => {
      const now = Math.floor(Date.now() / 1000);
      for (const [auth, status] of [
        [undefined, 401],
        ['Bearer invalid', 401],
        [await token('north', { iss: 'https://other.invalid' }), 401],
        [await token('north', {}, 'api://foreign'), 401],
        [await token('north', { tenant_id: ['north', 'south'] }), 403],
        [await token('north', { scope: 'reports:read' }), 403],
        [await token('north', { auth_time: now - 120 }), 403],
        [await token('north', { auth_time: now + 120 }), 403],
        [await token('north', { auth_time: String(now) }), 403],
        [await token('north', { acr: 'other' }), 403],
        [await token('north', { amr: ['pwd'], mfa: true }), 403],
        [await token('north', { amr: ['otp'] }), 403],
      ] as const) {
        const response = await post(origin, auth, undefined, {
          cookie: 'tenant=south',
          'x-tenant-id': 'south',
        });
        assert.equal(response.status, status);
        assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
      }
      assert.equal((await post(origin, await token('north'))).status, 200);
    },
  );
  assert.equal(reads, 1);
  assert.equal(outbox.size, 1);
  assert.equal(events.length, 1);
  assert.equal(events[0]?.status, 'ok');
});

test('Deny foreign rows, injected output selections and unauthorized subjects', async () => {
  const { backend, outbox } = memoryBackend();
  const { events } = await exercise(backend, async ({ origin, token }) => {
    const auth = await token('north');
    for (const body of [
      { id: 'monthly', tenant: 'south' },
      { id: 'monthly', destination: 'other' },
      { id: '../annual' },
      { id: 'monthly\n' },
    ]) {
      assert.equal((await post(origin, auth, body)).status, 400);
    }
    const spoof = await post(origin, auth, { id: 'annual' }, { 'x-tenant-id': 'south' });
    assert.equal(spoof.status, 404);
    assert.doesNotMatch(JSON.stringify(spoof.body), /annual|south/);
    assert.equal((await post(origin, await token('north', { sub: 'visitor' }))).status, 404);
  });
  assert.equal(outbox.size, 0);
  assert.equal(events.length, 2);
  assert.ok(
    events.every(
      (e) => e.tenantId === 'north' && e.status === 'error' && !e.counters['reports.accepted'],
    ),
  );
});

test('Reject incorrect store results and revoke access before dispatch', async () => {
  const { backend, outbox } = memoryBackend();
  let checks = 0;
  const { events } = await exercise(
    {
      ...backend,
      async read(tenant, id, signal) {
        const record = await backend.read(tenant, 'monthly', signal);
        return id === 'annual' ? { ...record!, tenant: 'south', id } : record;
      },
      async authorize() {
        checks++;
        return false;
      },
    },
    async ({ origin, token }) => {
      const auth = await token('north');
      assert.equal((await post(origin, auth, { id: 'annual' })).status, 404);
      assert.equal((await post(origin, auth, { id: 'weekly' })).status, 404);
      assert.equal((await post(origin, auth)).status, 403);
    },
  );
  assert.equal(checks, 1);
  assert.equal(outbox.size, 0);
  assert.equal(events.length, 3);
  assert.ok(events.every((e) => e.status === 'error' && !e.counters['reports.csv.bytes']));
});

test('Backend errors remain private and an uncertain dispatch is never retried', async () => {
  const { backend } = memoryBackend();
  let attempts = 0;
  const { events, logs } = await exercise(
    {
      ...backend,
      async dispatch() {
        attempts++;
        throw new Error('confidential-sink-failure');
      },
    },
    async ({ origin, token }) => {
      const response = await post(origin, await token('north'));
      assert.equal(response.status, 500);
      assert.doesNotMatch(JSON.stringify(response.body), /confidential-sink-failure/);
    },
  );
  assert.equal(attempts, 1);
  assert.doesNotMatch(logs + JSON.stringify(events), /confidential-sink-failure/);
  assert.equal(events.length, 1);
  assert.equal(events[0]?.status, 'error');
  assert.equal(events[0]?.counters['reports.accepted'], undefined);
});

test('The disposable CLI exits after draining the application and issuer', async () => {
  const { stdout, stderr } = await promisify(execFile)(process.execPath, ['dist/main.js'], {
    cwd: new URL('../../..', import.meta.url),
    timeout: 15000,
  });
  assert.equal(stderr, '');
  assert.deepEqual(JSON.parse(stdout), { accepted: 2, events: 2 });
});

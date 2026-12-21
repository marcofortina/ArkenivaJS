// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import type { Application } from '@arkenivajs/core';
import { exercise, post, startIssuer } from '../../src/fixture.js';
import { grantKey, grantValue, sharedBackend, startStorage } from '../../src/storage.js';
import { relay } from '../relay.js';

async function seed(app: Application, schema: string) {
  assert.match(schema, /^reports_[a-f0-9]{24}$/);
  for (const text of [
    `CREATE TABLE ${schema}.documents(tenant text NOT NULL, owner_id text NOT NULL, id text NOT NULL,
      revision text NOT NULL, description text NOT NULL, enabled boolean NOT NULL, PRIMARY KEY (tenant,owner_id,id))`,
    `INSERT INTO ${schema}.documents VALUES
      ('north','analyst','monthly','1','private north',true),
      ('south','analyst','monthly','2','private south',true),
      ('south','analyst','annual','1','private archive',true),
      ('north','other','monthly','3','other subject',true)`,
    `ALTER TABLE ${schema}.documents ENABLE ROW LEVEL SECURITY`,
    `ALTER TABLE ${schema}.documents FORCE ROW LEVEL SECURITY`,
    `CREATE POLICY authorized_rows ON ${schema}.documents USING (
      tenant=current_setting('reports.tenant',true) AND owner_id=current_setting('reports.owner',true))`,
  ])
    await app.sql.execute('reports', { text });
}

test('Two report workers enforce PostgreSQL row policy and observe Redis revocation before delivery', async (t) => {
  const smtp = await relay(t);
  const schema = 'reports_' + randomBytes(12).toString('hex');
  const ids = ['north', 'south'].map(() => randomBytes(16).toString('hex'));
  const keys = ids.map((id) => grantKey(schema, id));
  const issuer = await startIssuer();
  const apps: Application[] = [];
  let created = false;
  try {
    const first = await startStorage();
    apps.push(first);
    const second = await startStorage();
    apps.push(second);
    await first.sql.execute('reports', { text: 'CREATE SCHEMA ' + schema });
    created = true;
    await seed(first, schema);
    // Deliberately omit the application predicate to exercise the database policy independently.
    const all = { text: `SELECT description FROM ${schema}.documents ORDER BY description` };
    assert.deepEqual((await second.sql.query('reports', all)).rows, []);
    await second.sql.transaction('reports', async (tx) => {
      await tx.query({
        text: "SELECT set_config('reports.tenant','north',true),set_config('reports.owner','analyst',true)",
      });
      assert.deepEqual((await tx.query(all)).rows, [{ description: 'private north' }]);
    });
    assert.deepEqual((await second.sql.query('reports', all)).rows, []);
    for (const [index, tenant] of ['north', 'south'].entries())
      assert.equal(
        await first.redis!.set(keys[index]!, grantValue(issuer.issuer, 'analyst', tenant), {
          onlyIfAbsent: true,
          ttlMs: 120000,
        }),
        true,
      );

    const north = await issuer.token('north', { jti: ids[0] });
    const south = await issuer.token('south', { jti: ids[1] });
    const a = sharedBackend(first, schema, smtp.dispatch),
      b = sharedBackend(second, schema, smtp.dispatch);
    const results = await Promise.allSettled([
      exercise(
        a,
        async ({ origin }) => {
          assert.equal((await post(origin, north)).status, 200);
          assert.equal((await post(origin, north, { id: 'annual' })).status, 404);
          assert.equal(
            (await post(origin, await issuer.token('north', { jti: ids[1] }))).status,
            403,
          );
          assert.equal(
            (await post(origin, await issuer.token('north', { jti: ids[0], sub: 'other' }))).status,
            403,
          );
        },
        issuer,
      ),
      exercise(
        b,
        async ({ origin }) => {
          assert.equal((await post(origin, south)).status, 200);
          assert.equal((await post(origin, await issuer.token('south'))).status, 403);
        },
        issuer,
      ),
    ]);
    for (const result of results) {
      if (result.status === 'rejected') throw result.reason;
      assert.equal(result.value.events.filter((e) => e.status === 'ok').length, 1);
      assert.doesNotMatch(
        result.value.logs + JSON.stringify(result.value.events),
        /private north|private south|other subject|Bearer /,
      );
    }
    const accepted = await smtp.received();
    assert.equal(accepted.length, 2);
    for (const tenant of ['north', 'south']) {
      const name = Buffer.from(tenant).toString('hex') + '-monthly.csv';
      assert.deepEqual(
        accepted.find((message) => message.filename === name),
        {
          filename: name,
          to: [tenant + '@example.test'],
          mime: 'text/csv',
          content: 'id,description\nmonthly,private ' + tenant + '\n',
        },
      );
    }
    const revoked = await exercise(
      {
        ...b,
        async authorize(tenant, report, signal) {
          assert.equal(await first.redis!.del([keys[0]!]), 1);
          return b.authorize(tenant, report, signal);
        },
      },
      async ({ origin }) => {
        assert.equal((await post(origin, north)).status, 403);
        assert.equal((await post(origin, north)).status, 403);
      },
      issuer,
    );
    assert.equal(revoked.events.length, 2);
    assert.ok(revoked.events.every((e) => e.status === 'error' && !e.counters['reports.accepted']));
    assert.equal(await second.redis!.get(keys[0]!), null);
    assert.deepEqual(await smtp.received(), accepted);
  } finally {
    try {
      if (created) {
        try {
          await apps[0]!.redis!.del(keys);
        } finally {
          await apps[0]!.sql.execute('reports', { text: 'DROP SCHEMA ' + schema + ' CASCADE' });
        }
      }
    } finally {
      try {
        await Promise.all(apps.map((app) => app.stop()));
      } finally {
        await issuer.close();
      }
    }
  }
});

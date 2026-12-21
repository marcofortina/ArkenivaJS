// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import test from 'node:test';
import assert from 'node:assert/strict';
import { exercise, post } from '../../src/fixture.js';
import { memoryBackend } from '../../src/main.js';
import { relay } from '../relay.js';

test('Submit isolated CSV attachments over authenticated STARTTLS and deny cross-tenant delivery', async (t) => {
  const smtp = await relay(t);
  const { backend } = memoryBackend();
  const { events } = await exercise(
    { ...backend, dispatch: smtp.dispatch },
    async ({ origin, token }) => {
      const [north, south] = await Promise.all(
        ['north', 'south'].map(async (tenant) => post(origin, await token(tenant))),
      );
      assert.equal(north!.status, 200);
      assert.equal(south!.status, 200);
      assert.equal((await post(origin, await token('north'), { id: 'annual' })).status, 404);
    },
  );
  assert.equal(events.filter((e) => e.counters['reports.accepted']).length, 2);
  await exercise(
    {
      ...backend,
      dispatch: async (tenant, file, signal) =>
        smtp.dispatch(tenant, { ...file, name: '736f757468-monthly.csv' }, signal),
    },
    async ({ origin, token }) => {
      assert.equal((await post(origin, await token('north'))).status, 403);
    },
  );
  const messages = await smtp.received();
  assert.equal(messages.length, 2);
  for (const [tenant, value] of [
    ['north', '"North, January"'],
    ['south', "'=private-south"],
  ] as const) {
    const filename = Buffer.from(tenant).toString('hex') + '-monthly.csv';
    assert.deepEqual(
      messages.find((m) => m.filename === filename),
      {
        filename,
        to: [tenant + '@example.test'],
        content: 'id,description\nmonthly,' + value + '\n',
        mime: 'text/csv',
      },
    );
  }
});

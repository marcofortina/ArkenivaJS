// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

/** Audit only owned technical-budget rows; application reads retain their original expiry filter. */
export async function readPersistedOAuthBudget(backend, id) {
  const schema = backend.schema;
  assert.match(schema, /^security_[a-f0-9]{24}$/);
  assert.match(id, /^grant:\d{1,12}$/);
  const observed = await backend.app.sql.query('main', {
    text: `SELECT body::text AS body FROM ${schema}.security_records WHERE namespace=:namespace AND id=:id`,
    bindings: { namespace: 'oauth.budgets.v1', id },
  });
  assert.equal(observed.rows.length, 1);
  const record = JSON.parse(observed.rows[0].body);
  assert.deepEqual(Object.keys(record).sort(), [
    'count',
    'expiresAt',
    'kind',
    'minute',
    'ownerKey',
  ]);
  assert.equal(record.kind, 'oauth-budget-v1');
  assert.equal(
    record.ownerKey,
    createHash('sha256').update('arkenivajs.oauth.technical-budget.v1').digest('hex'),
  );
  assert.ok(Number.isSafeInteger(record.minute) && record.minute >= 0);
  assert.equal(id, 'grant:' + record.minute);
  assert.ok(Number.isSafeInteger(record.count) && record.count >= 1 && record.count <= 1000);
  assert.equal(record.expiresAt, new Date((record.minute + 2) * 60000).toISOString());
  return record;
}

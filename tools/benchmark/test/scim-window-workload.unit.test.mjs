// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate as nextTurn } from 'node:timers/promises';
import {
  prepareScimRead,
  scimReadWorkload,
  closeScimRead,
} from '../scim-workload.mjs';

import { scimWindowWorkload } from '../scim-window-workload.mjs';

/** Policy-model service only; actual authenticated SQL reads are verified separately. */
function readFixture() {
  const fixture = {
      marker: 'unit-scim-private-user',
      grant: { token: 'unit-only', externalId: 'unit-external' },
    },
    identity = {},
    tenant = {},
    body = {
      id: '00000000-0000-4000-8000-000000000001',
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
      userName: fixture.marker + '-read',
      externalId: fixture.grant.externalId + '-read',
      active: true,
      meta: { resourceType: 'User', version: '"1"' },
    };
  let posts = 0,
    gets = 0,
    transform = (value) => value;
  const auth = {
    async verifyBearer(header) {
      assert.equal(header, 'Bearer ' + fixture.grant.token);
      return identity;
    },
    tenantFrom(value) {
      assert.equal(value, identity);
      return tenant;
    },
  };
  const service = {
    auth: () => auth,
    async handle(request) {
      assert.equal(request.auth, tenant);
      if (request.method === 'POST') {
        posts++;
        assert.equal(request.body.userName, body.userName);
        assert.equal(request.body.externalId, body.externalId);
        return { status: 201, headers: { etag: '"1"' }, body: structuredClone(body) };
      }
      assert.equal(request.method, 'GET');
      assert.equal(request.path, '/Users/' + body.id);
      gets++;
      return transform({ status: 200, headers: { etag: '"1"' }, body: structuredClone(body) });
    },
  };
  return {
    fixture,
    service,
    counts: () => ({ posts, gets }),
    transform: (next) => {
      transform = next;
    },
  };
}

const records = [
  {
    operation: 'getUser',
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];

test('Checked SCIM models validate every body and ETag without retaining response bodies', async () => {
  const f = readFixture();
  f.fixture.checkedWindow = true;
  await prepareScimRead(f.service, f.fixture);
  try {
    for (const maxCalls of [0, 4801, 1.5])
      assert.throws(() => scimWindowWorkload(f.service, f.fixture, { maxCalls }));
    const window = scimWindowWorkload(f.service, f.fixture, { maxCalls: 3 }),
      check = window.validate('getUser');
    assert.throws(() => window.validate('foreign'));
    for (let i = 0; i < 3; i++) check(await window.workload.getUser());
    await assert.rejects(window.workload.getUser());
    const result = await window.complete(records);
    assert.equal(result.checkedUserReads, 3);
    assert.equal(result.peakRetainedResponses, 0);
    assert.equal(result.retainedPrivateResultsAfterCompletion, 0);
    assert.equal(result.activeCallbacks, 0);
    assert.deepEqual(f.counts(), { posts: 1, gets: 3 });
    assert.doesNotMatch(JSON.stringify(result), /unit-scim|unit-external|00000000/);
    await assert.rejects(window.workload.getUser());
    assert.throws(() => scimReadWorkload(f.service));
  } finally {
    closeScimRead(f.service);
  }
});

test('Checked SCIM callbacks reject status, body and ETag mutations immediately', async () => {
  for (const transform of [
    (value) => ({ ...value, status: 503 }),
    (value) => ({ ...value, headers: { etag: '"2"' } }),
    (value) => ({ ...value, body: { ...value.body, active: false } }),
    (value) => ({ ...value, body: { ...value.body, externalId: 'foreign' } }),
  ]) {
    const f = readFixture();
    f.fixture.checkedWindow = true;
    await prepareScimRead(f.service, f.fixture);
    f.transform(transform);
    const window = scimWindowWorkload(f.service, f.fixture);
    window.validate('getUser');
    try {
      await assert.rejects(window.workload.getUser());
      await assert.rejects(window.complete(records));
      assert.throws(() => scimReadWorkload(f.service));
    } finally {
      closeScimRead(f.service);
    }
  }
});

test('Unchecked and late SCIM responses cannot reopen closed private state', async () => {
  const f = readFixture();
  f.fixture.checkedWindow = true;
  await prepareScimRead(f.service, f.fixture);
  let release, enter;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      enter = done;
    });
  f.transform(async (value) => {
    enter();
    await gate;
    return value;
  });
  const window = scimWindowWorkload(f.service, f.fixture);
  window.validate('getUser');
  const pending = window.workload.getUser();
  try {
    await ready;
    await nextTurn();
    await assert.rejects(window.workload.getUser());
    await assert.rejects(window.complete(records));
  } finally {
    release();
    await assert.rejects(pending);
    closeScimRead(f.service);
  }
  assert.throws(() => scimReadWorkload(f.service));
  const other = readFixture();
  other.fixture.checkedWindow = true;
  await prepareScimRead(other.service, other.fixture);
  const unchecked = scimWindowWorkload(other.service, other.fixture);
  unchecked.validate('getUser');
  try {
    for (let i = 0; i < 3; i++) await unchecked.workload.getUser();
    await assert.rejects(unchecked.complete(records));
  } finally {
    closeScimRead(other.service);
  }
});

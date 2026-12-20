// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  ldapGroupProjection,
  nativeLdapGroups,
  prepareLdapGroups,
} from '../ldap-groups-workload.mjs';

test('LDAP group projections reject duplicate, changed and oversized directory results', async () => {
  const group = { dn: 'cn=bounded,dc=fixture,dc=invalid', name: 'bounded' };
  assert.deepEqual(ldapGroupProjection([group]), [group]);
  for (const value of [
    null,
    [group, group],
    [group, { ...group, dn: 'other' }, { ...group, dn: 'third' }],
    [{ ...group, unexpected: true }],
    [{ ...group, name: '' }],
    [{ ...group, dn: 'x'.repeat(2049) }],
  ])
    assert.throws(() => ldapGroupProjection(value));
  for (const maxCalls of [0, 121, '3', 1.5])
    await assert.rejects(prepareLdapGroups({}, {}, { maxCalls }));
  for (const caPem of [undefined, '', Buffer.from('not-a-certificate'), 'x'.repeat(65537)])
    assert.throws(() => nativeLdapGroups({ url: 'ldaps://127.0.0.1:16389', caPem }));
});

test('LDAP group campaigns reject undeclared modes and non-disposable smoke before fixture access', async () => {
  for (const mode of ['--full', '--smoke'])
    await assert.rejects(
      promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../ldap-groups.mjs', import.meta.url)),
          mode,
          '/unused-owned-output',
        ],
        {
          timeout: 5000,
          maxBuffer: 65536,
          env: {
            ...process.env,
            ARKENIVA_LDAP_BENCHMARK_DISPOSABLE: '0',
            ARKENIVA_LDAP_FIXTURE: '/unused-owned-fixture',
          },
        },
      ),
      (error) => error.stderr.includes('AssertionError') && !error.stderr.includes('ENOENT'),
    );
});

const live = Boolean(process.env.ARKENIVA_LDAP_FIXTURE);
async function ownedFixture() {
  return {
    ...JSON.parse(await readFile(process.env.ARKENIVA_LDAP_FIXTURE, 'utf8')),
    url: process.env.ARKENIVA_LDAP_COMPARISON_URL ?? 'ldaps://127.0.0.1:16389',
  };
}

test(
  'Live group references reject an invalid trust bundle and a certificate for another peer',
  { skip: !live },
  async () => {
    const fixture = await ownedFixture(),
      user = await nativeLdapGroups(fixture).findUser({ username: 'alice' });
    assert.ok(user);
    for (const changed of [
      { ...fixture, caPem: 'untrusted-test-certificate' },
      { ...fixture, url: 'ldaps://127.0.0.1:16390' },
    ])
      await assert.rejects(nativeLdapGroups(changed).getGroups(user.dn));
  },
);
test(
  'Live nested LDAPS callbacks reconcile a final readback and retire private results',
  { skip: !live },
  async () => {
    const fixture = await ownedFixture(),
      service = nativeLdapGroups(fixture),
      active = await prepareLdapGroups(service, fixture, { maxCalls: 3 });
    try {
      for (let index = 0; index < 3; index++)
        assert.equal(await active.workload.resolveNestedGroups(), true);
      assert.deepEqual(await active.complete(3), {
        actualGroupCallbacks: 3,
        independentlyCheckedGroupResults: 3,
        fixtureGroupDepth: 2,
        groupsPerCallback: 2,
        independentFinalReadbacks: 1,
        retainedPrivateProjectionsAfterCompletion: 0,
        activeCallbacks: 0,
        nativeSearchCountMeasured: false,
      });
      await assert.rejects(active.workload.resolveNestedGroups());
      await assert.rejects(active.complete(3));
    } finally {
      active.close();
    }
  },
);

test(
  'Missing, duplicate, partial and failing LDAP group results cannot complete',
  { skip: !live },
  async () => {
    const fixture = await ownedFixture();
    for (const kind of ['missing', 'duplicate', 'partial', 'provider']) {
      const native = nativeLdapGroups(fixture);
      let measuring = false;
      const service = {
          findUser: native.findUser,
          async getGroups(dn) {
            if (measuring && kind === 'provider')
              throw new Error('The synthetic directory is unavailable');
            const result = await native.getGroups(dn);
            if (!measuring || kind === 'partial') return result;
            if (kind === 'missing') return [];
            return [result[0], result[0]];
          },
        },
        active = await prepareLdapGroups(service, fixture);
      try {
        measuring = true;
        if (kind !== 'partial') await assert.rejects(active.workload.resolveNestedGroups());
        await assert.rejects(active.complete(1));
        await assert.rejects(active.workload.resolveNestedGroups());
      } finally {
        active.close();
      }
    }
  },
);

test(
  'Concurrent and late group callbacks cannot reopen retired private state',
  { skip: !live },
  async () => {
    const fixture = await ownedFixture(),
      native = nativeLdapGroups(fixture);
    let measuring = false,
      release,
      enter,
      active;
    const gate = new Promise((done) => {
        release = done;
      }),
      entered = new Promise((done) => {
        enter = done;
      }),
      service = {
        findUser: native.findUser,
        async getGroups(dn) {
          if (measuring) {
            enter();
            await gate;
          }
          return native.getGroups(dn);
        },
      };
    try {
      active = await prepareLdapGroups(service, fixture, { maxCalls: 2 });
      measuring = true;
      const pending = active.workload.resolveNestedGroups();
      await entered;
      const rejected = assert.rejects(pending);
      await assert.rejects(active.workload.resolveNestedGroups());
      release();
      await rejected;
      await assert.rejects(active.complete(1));
    } finally {
      release();
      active?.close();
    }
  },
);

test(
  'An independent final group readback seals the callback admission boundary',
  { skip: !live },
  async () => {
    const fixture = await ownedFixture(),
      active = await prepareLdapGroups(nativeLdapGroups(fixture), fixture);
    try {
      const completion = active.complete(0),
        rejected = assert.rejects(completion);
      await assert.rejects(active.workload.resolveNestedGroups());
      await rejected;
      await assert.rejects(active.complete(0));
    } finally {
      active.close();
    }
  },
);

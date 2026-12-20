// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { nativeLdapGroups, prepareLdapGroups } from '../ldap-groups-workload.mjs';
import { ldapGroupWindowWorkload } from '../ldap-groups-window-workload.mjs';

const operation = 'resolveNestedGroups',
  records = [{ operation, helperCalls: 2, warmupHelperCalls: 1 }],
  live = Boolean(process.env.ARKENIVA_LDAP_FIXTURE);
async function fixture() {
  return {
    ...JSON.parse(await readFile(process.env.ARKENIVA_LDAP_FIXTURE, 'utf8')),
    url: 'ldaps://127.0.0.1:16389',
  };
}
test('Group window capacities cannot coerce or silently extend the legacy corpus', async () => {
  for (const maxCalls of [0, 4801, '3', 1.5])
    assert.throws(() => ldapGroupWindowWorkload(undefined, { maxCalls }));
  await assert.rejects(prepareLdapGroups({}, {}, { maxCalls: 121 }));
  await assert.rejects(prepareLdapGroups({}, {}, { maxCalls: 4801, checkedWindow: true }));
  await assert.rejects(prepareLdapGroups({}, {}, { maxCalls: 240, checkedWindow: 'true' }));
});

test(
  'Real group windows check each offered result and reconcile a fresh native readback',
  { skip: !live },
  async () => {
    const f = await fixture(),
      controller = await prepareLdapGroups(nativeLdapGroups(f), f, {
        maxCalls: 3,
        checkedWindow: true,
      }),
      window = ldapGroupWindowWorkload(controller, { maxCalls: 3 });
    try {
      assert.throws(() => window.validate('unknown'));
      const check = window.validate(operation);
      for (let index = 0; index < 3; index++) {
        const value = await window.workload[operation]();
        assert.throws(() => check(false));
        check(value);
      }
      const result = await window.complete(records);
      assert.equal(result.checkedOfferedGroupResults, 3);
      assert.equal(result.actualGroupCallbacks, 3);
      assert.equal(result.independentFinalReadbacks, 1);
      assert.equal(result.retainedPrivateProjectionsAfterCompletion, 0);
      assert.equal(result.retainedPrivateResultsAfterCompletion, 0);
      assert.equal(result.numericObservationLimit, 3);
      await assert.rejects(window.workload[operation]());
      await assert.rejects(window.complete(records));
    } finally {
      controller.close();
    }
  },
);

test(
  'Unvalidated real group offers cannot complete or retain their private projection',
  { skip: !live },
  async () => {
    const f = await fixture(),
      controller = await prepareLdapGroups(nativeLdapGroups(f), f, {
        maxCalls: 3,
        checkedWindow: true,
      }),
      window = ldapGroupWindowWorkload(controller, { maxCalls: 3 });
    try {
      window.validate(operation);
      for (let index = 0; index < 3; index++) await window.workload[operation]();
      await assert.rejects(window.complete(records));
      await assert.rejects(controller.workload[operation]());
    } finally {
      controller.close();
    }
  },
);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { ldapWindowWorkload } from '../ldap-window-workload.mjs';
import { nativeLdap, verifyLdap, ldapWorkload, closeLdapObservations } from '../ldap-workload.mjs';

async function ownedFixture() {
  const metadata = JSON.parse(await readFile(process.env.ARKENIVA_LDAP_FIXTURE, 'utf8'));
  return { ...metadata, url: 'ldaps://127.0.0.1:16389', checkedWindow: true };
}

test('Checked LDAP callback capacities are validated before service or fixture access', () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => ldapWindowWorkload({}, {}, { maxCalls }));
});

test(
  'Actual checked LDAPS searches require validation, reconcile a native readback and release private projections',
  { timeout: 30000, skip: !process.env.ARKENIVA_LDAP_FIXTURE },
  async () => {
    const fixture = await ownedFixture(),
      service = nativeLdap(fixture),
      operation = 'verified-service-bind-and-user-search';
    try {
      await verifyLdap(service, fixture);
      const active = ldapWindowWorkload(service, fixture, { maxCalls: 3 }),
        check = active.validate(operation);
      assert.throws(() => active.validate('unknown'));
      for (let index = 0; index < 3; index++) {
        const pending = active.workload[operation]();
        if (index === 0) await assert.rejects(active.workload[operation]());
        const result = await pending;
        assert.throws(() => check(false));
        check(result);
      }
      await assert.rejects(active.workload[operation]());
      const result = await active.complete([
        {
          operation,
          sampleCount: 2,
          helperCalls: 2,
          warmupHelperCalls: 1,
          rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
        },
      ]);
      assert.equal(result.actualSearchCallbacks, 3);
      assert.equal(result.successfulProjectedSearches, 3);
      assert.equal(result.checkedProjectedSearches, 3);
      assert.equal(result.independentVerifiedReadbacks, 1);
      assert.equal(result.activeSearchCallbacks, 0);
      assert.equal(result.activeCallbacks, 0);
      assert.equal(result.retainedPrivateResultsAfterCompletion, 0);
      assert.throws(() => ldapWorkload(service));
      await assert.rejects(active.complete([]));
      await assert.rejects(active.workload[operation]());
    } finally {
      closeLdapObservations(service);
    }
  },
);

test(
  'Unvalidated actual LDAPS results cannot complete a checked window or retain the private projection',
  { timeout: 30000, skip: !process.env.ARKENIVA_LDAP_FIXTURE },
  async () => {
    const fixture = await ownedFixture(),
      service = nativeLdap(fixture),
      operation = 'verified-service-bind-and-user-search';
    try {
      await verifyLdap(service, fixture);
      const active = ldapWindowWorkload(service, fixture);
      active.validate(operation);
      await active.workload[operation]();
      await active.workload[operation]();
      await assert.rejects(active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
      assert.throws(() => ldapWorkload(service));
    } finally {
      closeLdapObservations(service);
    }
  },
);

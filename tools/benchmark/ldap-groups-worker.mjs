// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { ldapPlugin, LDAP_CAPABILITY } from '@arkenivajs/security-ldap';
import { runPureWorker } from './pure-worker.mjs';
import { ldapSettings } from './ldap-workload.mjs';
import { nativeLdapGroups, prepareLdapGroups } from './ldap-groups-workload.mjs';

let active;
runPureWorker({
  name: 'ldap',
  native: nativeLdapGroups,
  framework: (fixture) => ({
    plugin: ldapPlugin({ ...ldapSettings(fixture), maxGroupDepth: 2, maxEntries: 2 }),
    key: LDAP_CAPABILITY,
    dispose: () => active?.close(),
  }),
  async verify(service, fixture) {
    active = await prepareLdapGroups(service, fixture);
    return active.verification;
  },
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  workload: () => active.workload,
  async complete(_service, { measure, records }) {
    if (measure) {
      assert.equal(records.length, 1);
      assert.equal(records[0].operation, 'resolveNestedGroups');
      assert.equal(records[0].sampleCount, 100);
      assert.equal(records[0].warmupIterations, 20);
    } else assert.equal(records.length, 0);
    return active.complete(measure ? 120 : 0);
  },
  close: () => active?.close(),
});

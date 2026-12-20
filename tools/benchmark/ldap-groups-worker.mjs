// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { ldapPlugin, LDAP_CAPABILITY } from '@arkenivajs/security-ldap';
import { runPureWorker } from './pure-worker.mjs';
import { ldapSettings } from './ldap-workload.mjs';
import { nativeLdapGroups, prepareLdapGroups } from './ldap-groups-workload.mjs';
import {
  ldapGroupWindowOperations,
  ldapGroupWindowWorkload,
} from './ldap-groups-window-workload.mjs';

let active, window;
runPureWorker({
  name: 'ldap',
  sustainedOperations: ldapGroupWindowOperations,
  validateSample: (operation) => window.validate(operation),
  native: nativeLdapGroups,
  framework: (fixture) => ({
    plugin: ldapPlugin({ ...ldapSettings(fixture), maxGroupDepth: 2, maxEntries: 2 }),
    key: LDAP_CAPABILITY,
    dispose: () => active?.close(),
  }),
  async verify(service, fixture) {
    active = await prepareLdapGroups(service, fixture, {
      maxCalls: fixture.checkedWindow ? 4800 : 120,
      checkedWindow: fixture.checkedWindow === true,
    });
    return active.verification;
  },
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  workload(_service, fixture) {
    if (fixture.checkedWindow) {
      window = ldapGroupWindowWorkload(active);
      return window.workload;
    }
    return active.workload;
  },
  async complete(_service, { measure, records, fixture }) {
    if (fixture.checkedWindow) return window.complete(records);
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

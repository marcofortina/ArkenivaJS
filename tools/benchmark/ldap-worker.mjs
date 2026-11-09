// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { ldapPlugin, LDAP_CAPABILITY } from '@arkenivajs/security-ldap';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPureWorker } from './pure-worker.mjs';
import { ldapWindowOperations, ldapWindowWorkload } from './ldap-window-workload.mjs';
import {
  ldapSettings,
  nativeLdap,
  verifyLdap,
  ldapWorkload,
  ldapObservations,
  closeLdapObservations,
} from './ldap-workload.mjs';

let active, activeService;
export const ldapAdapter = {
  name: 'ldap',
  sustainedOperations: ldapWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeLdap,
  framework: (fixture) => ({
    plugin: ldapPlugin(ldapSettings(fixture)),
    key: LDAP_CAPABILITY,
    dispose: () => closeLdapObservations(activeService),
  }),
  async verify(service, fixture) {
    activeService = service;
    return verifyLdap(service, fixture);
  },
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = ldapWindowWorkload(service, fixture);
      return active.workload;
    }
    return ldapWorkload(service);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow ? active.complete(state.records) : ldapObservations(service, state),
  close: (service) => closeLdapObservations(service),
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(ldapAdapter);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { apiPlugin } from '@arkenivajs/api';
import { securityPlugin } from '@arkenivajs/security';
import { scimPlugin, SCIM_CAPABILITY } from '@arkenivajs/security-scim';
import { runPureWorker } from './pure-worker.mjs';
import { scimWindowOperations, scimWindowWorkload } from './scim-window-workload.mjs';
import { closeScimRead } from './scim-workload.mjs';
import {
  grantScim,
  nativeScim,
  rememberScimOwner,
  scimSettings,
  verifyScim,
  prepareScimRead,
  scimReadWorkload,
  completeScimRead,
  scimIterations,
  scimWarmupIterations,
} from './scim-workload.mjs';

let active, activeService;
runPureWorker({
  name: 'scim',
  sustainedOperations: scimWindowOperations,
  validateSample: (operation) => active.validate(operation),
  native: nativeScim,
  async framework(fixture, mode) {
    await grantScim(fixture);
    return {
      plugin: scimPlugin(scimSettings(fixture)),
      key: SCIM_CAPABILITY,
      dispose: () => closeScimRead(activeService),
      plugins: [
        securityPlugin({
          allowInsecureLoopback: true,
          jwksUrl: fixture.issuer + '/keys',
          authorizeTenant: (_identity, tenant) => tenant === fixture.grant.tenant,
        }),
        apiPlugin({ dependencies: ['security', ...(mode === 'FRAMEWORK' ? [] : ['telemetry'])] }),
      ],
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      http: { host: '127.0.0.1', port: 0 },
      configure: rememberScimOwner,
    };
  },
  async verify(service, fixture) {
    activeService = service;
    const result = await verifyScim(service, fixture);
    if (fixture.sampleReads) await prepareScimRead(service, fixture);
    return result;
  },
  asynchronous: true,
  iterations: scimIterations,
  warmupIterations: scimWarmupIterations,
  retainRawSamples: true,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = scimWindowWorkload(service, fixture);
      return active.workload;
    }
    return scimReadWorkload(service);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow ? active.complete(state.records) : completeScimRead(service, state),
  close: closeScimRead,
});

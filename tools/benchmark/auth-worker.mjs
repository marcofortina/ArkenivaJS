// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { COMPONENTS } from '@arkenivajs/core';
import { securityPlugin } from '@arkenivajs/security';
import { runPureWorker } from './pure-worker.mjs';
import { authWindowOperations, authWindowWorkload } from './auth-window-workload.mjs';
import {
  authConnection,
  nativeAuth,
  verifyAuth,
  authWorkload,
  completeAuth,
} from './auth-workload.mjs';

let active;
let nativeMode = false;
runPureWorker({
  name: 'auth',
  sustainedOperations: authWindowOperations,
  validateSample: (operation) => active.validate(operation),
  retainRawSamples: true,
  asynchronous: true,
  iterations: 1000,
  warmupIterations: 100,
  native(fixture) {
    nativeMode = true;
    return nativeAuth(fixture);
  },
  framework(fixture) {
    nativeMode = false;
    authConnection(fixture);
    return {
      plugin: securityPlugin({
        jwksUrl: fixture.issuer + '/keys',
        allowInsecureLoopback: true,
        clockToleranceSeconds: 0,
        authorizeTenant: (_identity, tenant) => tenant === fixture.tenant,
      }),
      key: COMPONENTS.auth,
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
    };
  },
  verify: verifyAuth,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = authWindowWorkload(service, fixture, { requirePublicProvenance: !nativeMode });
      return active.workload;
    }
    return authWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow ? active.complete(state.records) : completeAuth(service, state),
});

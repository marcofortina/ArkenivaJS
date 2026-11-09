// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { cryptoPlugin } from '@arkenivajs/security-crypto';
import { oauthClientPlugin, OAUTH_CLIENT_CAPABILITY } from '@arkenivajs/security-oauth-client';
import { runPureWorker } from './pure-worker.mjs';
import { oauthWindowOperations, oauthWindowWorkload } from './oauth-window-workload.mjs';
import {
  oauthPorts,
  oauthSettings,
  nativeOAuth,
  verifyOAuth,
  oauthIterations,
  oauthWarmupIterations,
  oauthWorkload,
  completeOAuthWorkload,
  closeOAuthWorkload,
} from './oauth-workload.mjs';

let active, activeService;
runPureWorker({
  name: 'oauth',
  sustainedOperations: oauthWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  native: nativeOAuth,
  framework(fixture) {
    const ports = oauthPorts(fixture);
    return {
      plugin: oauthClientPlugin(oauthSettings(fixture, ports)),
      key: OAUTH_CLIENT_CAPABILITY,
      dispose: () => closeOAuthWorkload(activeService),
      plugins: [
        cryptoPlugin({
          secrets: ports.secretProvider,
          encryptionKeyRefs: ['enc'],
          signingKeyRefs: ['mac'],
          policy: {
            maxConcurrent: 4,
            timeoutMs: 10000,
            maxInputBytes: 65536,
            maxOutputBytes: 65536,
          },
        }),
      ],
    };
  },
  verify(service, fixture) {
    activeService = service;
    return verifyOAuth(service, fixture);
  },
  iterations: oauthIterations,
  warmupIterations: oauthWarmupIterations,
  retainRawSamples: true,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = oauthWindowWorkload(service, fixture);
      return active.workload;
    }
    return oauthWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeOAuthWorkload(service, state),
  close: (service) => closeOAuthWorkload(service),
});

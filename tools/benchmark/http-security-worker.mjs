// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { COMPONENTS } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { securityHttpPlugin } from '@arkenivajs/security-http';
import { runPureWorker } from './pure-worker.mjs';
import { headerWindowOperations, headerWindowWorkload } from './http-security-window-workload.mjs';
import {
  headerSettings,
  configureHeaders,
  nativeHeaders,
  verifyHeaders,
  headerWorkload,
  closeHeaderObservations,
} from './http-security-workload.mjs';

let active, activeFixture;
runPureWorker({
  name: 'http-security',
  sustainedOperations: headerWindowOperations,
  validateSample: (operation) => active.validate(operation),
  retainRawSamples: true,
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  native: nativeHeaders,
  framework(fixture, mode) {
    const authority = headerSettings();
    return {
      plugin: securityHttpPlugin(authority.settings),
      plugins: [apiPlugin({ dependencies: mode === 'FRAMEWORK' ? [] : ['telemetry'] })],
      http: { host: '127.0.0.1', port: 0 },
      telemetryOptions: { labelValues: { route: ['/headers', '/failure', 'unmatched'] } },
      key: COMPONENTS.api,
      configure: (app) => configureHeaders(app, fixture),
      dispose() {
        try {
          authority.close();
        } finally {
          closeHeaderObservations(fixture);
        }
      },
    };
  },
  verify(service, fixture) {
    activeFixture = fixture;
    return verifyHeaders(service, fixture);
  },
  workload(service, fixture) {
    activeFixture = fixture;
    if (fixture.checkedWindow) {
      active = headerWindowWorkload(service, fixture);
      return active.workload;
    }
    return headerWorkload(service);
  },
  complete: (_service, state) => (state.fixture.checkedWindow ? active.complete(state) : undefined),
  async close(service) {
    try {
      await service.close();
    } finally {
      closeHeaderObservations(activeFixture);
    }
  },
});

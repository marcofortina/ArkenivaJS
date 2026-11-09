// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { samlPlugin, SAML_CAPABILITY } from '@arkenivajs/security-saml';
import { runPureWorker } from './pure-worker.mjs';
import { samlWindowOperations, samlWindowWorkload } from './saml-window-workload.mjs';
import {
  nativeSaml,
  samlSettings,
  verifySaml,
  prepareSamlRedirect,
  samlRedirectWorkload,
  completeSamlRedirect,
  closeSamlRedirect,
} from './saml-workload.mjs';

let active, activeService;
runPureWorker({
  sustainedOperations: samlWindowOperations,
  validateSample: (operation) => active.validate(operation),
  name: 'saml',
  native: nativeSaml,
  framework: (fixture) => ({
    plugin: samlPlugin(samlSettings(fixture)),
    key: SAML_CAPABILITY,
    dispose: () => closeSamlRedirect(activeService),
  }),
  async verify(service, fixture) {
    activeService = service;
    const result = await verifySaml(service, fixture);
    if (fixture.sampleRedirect) prepareSamlRedirect(service, fixture);
    return result;
  },
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = samlWindowWorkload(service, fixture);
      return active.workload;
    }
    return samlRedirectWorkload(service);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeSamlRedirect(service, state),
  close: closeSamlRedirect,
});

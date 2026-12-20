// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { samlPlugin, SAML_CAPABILITY } from '@arkenivajs/security-saml';
import { runPureWorker } from './pure-worker.mjs';
import { nativeSaml, samlSettings, verifySaml } from './saml-workload.mjs';
import { prepareSamlAcs } from './saml-acs-workload.mjs';
import { samlAcsWindowOperations, samlAcsWindowWorkload } from './saml-acs-window-workload.mjs';

let active, window;
runPureWorker({
  name: 'saml',
  sustainedOperations: samlAcsWindowOperations,
  validateSample: (operation) => window.validate(operation),
  native: nativeSaml,
  framework: (fixture) => ({
    plugin: samlPlugin(samlSettings(fixture)),
    key: SAML_CAPABILITY,
    dispose() {
      active?.close();
      window?.close();
    },
  }),
  async verify(service, fixture) {
    const result = await verifySaml(service, fixture);
    if (fixture.checkedAcsWindow) window = samlAcsWindowWorkload(service, fixture);
    else if (fixture.sampleAcs) active = await prepareSamlAcs(service, fixture);
    return result;
  },
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  workload: (_service, fixture) => (fixture.checkedAcsWindow ? window.workload : active.workload),
  async complete(_service, { measure, records, fixture }) {
    if (fixture.checkedAcsWindow) return window.complete(records);
    if (!measure) {
      assert.equal(records.length, 0);
      return;
    }
    assert.equal(records.length, 1);
    assert.equal(records[0].operation, 'signedPostResponseVerification');
    assert.equal(records[0].sampleCount, 100);
    assert.equal(records[0].warmupIterations, 20);
    return active.complete(120);
  },
  close() {
    active?.close();
    window?.close();
  },
});

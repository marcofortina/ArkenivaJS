// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { soapPlugin, SOAP_CAPABILITY } from '@arkenivajs/soap';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPureWorker } from './pure-worker.mjs';
import { soapWindowOperations, soapWindowWorkload } from './soap-window-workload.mjs';
import {
  nativeSoap,
  soapSettings,
  verifySoap,
  soapWorkload,
  soapObservations,
  closeSoapObservations,
} from './soap-workload.mjs';

let active;
export const soapAdapter = {
  name: 'soap',
  sustainedOperations: soapWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeSoap,
  framework: (fixture) => ({ plugin: soapPlugin(soapSettings(fixture)), key: SOAP_CAPABILITY }),
  verify: verifySoap,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = soapWindowWorkload(service, fixture);
      return active.workload;
    }
    return soapWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture?.checkedWindow
      ? active.complete(state.records)
      : soapObservations(service, state),
  async close(service) {
    try {
      await closeSoapObservations(service);
    } finally {
      await service?.close();
    }
  },
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(soapAdapter);

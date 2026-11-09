// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPureWorker } from './pure-worker.mjs';
import { csvWindowOperations, csvWindowWorkload } from './csv-window-workload.mjs';
import {
  nativeCsv,
  csvSettings,
  verifyCsv,
  csvWorkload,
  csvObservations,
} from './csv-workload.mjs';
let active;
export const csvAdapter = {
  name: 'csv',
  sustainedOperations: csvWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeCsv,
  async framework() {
    const { dataCsvPlugin, CSV_CAPABILITY } = await import('@arkenivajs/data-csv');
    return { plugin: dataCsvPlugin(csvSettings), key: CSV_CAPABILITY };
  },
  verify: verifyCsv,
  workload(service, fixture) {
    if (fixture?.checkedWindow) {
      active = csvWindowWorkload(service);
      return active.workload;
    }
    return csvWorkload(service);
  },
  complete: (service, state) =>
    state.fixture?.checkedWindow ? active.complete(state.records) : csvObservations(service, state),
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(csvAdapter);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { dataJsonPlugin, JSON_CAPABILITY } from '@arkenivajs/data-json';
import { runPureWorker } from './pure-worker.mjs';
import { jsonWindowOperations, jsonWindowWorkload } from './json-window-workload.mjs';
import {
  jsonSettings,
  nativeJson,
  verifyJson,
  jsonWorkload,
  completeJsonWorkload,
  jsonIterations,
  jsonWarmupIterations,
} from './json-workload.mjs';

let active;
runPureWorker({
  name: 'json',
  sustainedOperations: jsonWindowOperations,
  validateSample: (operation) => active.validate(operation),
  native: nativeJson,
  framework: () => ({ plugin: dataJsonPlugin(jsonSettings()), key: JSON_CAPABILITY }),
  verify: verifyJson,
  iterations: jsonIterations,
  warmupIterations: jsonWarmupIterations,
  retainRawSamples: true,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = jsonWindowWorkload(service, fixture);
      return active.workload;
    }
    return jsonWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeJsonWorkload(service, state),
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { setImmediate } from 'node:timers/promises';
import { runPureWorker } from '../../pure-worker.mjs';
import {
  nativeCore,
  frameworkCore,
  verifyCore,
  coreWorkload,
  coreWindowOperations,
  coreWindowValidator,
} from '../../core-workload.mjs';

runPureWorker({
  name: 'core-async-check-control',
  asynchronousValidation: true,
  sustainedOperations: coreWindowOperations,
  validateSample(operation) {
    const check = coreWindowValidator(operation);
    return async (value) => {
      await setImmediate();
      check(value);
    };
  },
  native: nativeCore,
  framework: frameworkCore,
  verify: verifyCore,
  workload: coreWorkload,
  close: (service) => service.close(),
});

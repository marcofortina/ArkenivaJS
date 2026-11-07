// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runPureWorker } from './pure-worker.mjs';
import {
  nativeItalianEid,
  italianEidFramework,
  verifyItalianEid,
  italianEidIterations,
  italianEidWarmupIterations,
  italianEidWorkloads,
  completeItalianEid,
  recordItalianEidFailure,
} from './italian-eid-workload.mjs';

runPureWorker({
  name: 'italian-eid',
  asynchronous: true,
  native: nativeItalianEid,
  framework: italianEidFramework,
  async verify(service) {
    try {
      return await verifyItalianEid(service);
    } catch (error) {
      await recordItalianEidFailure(service, error, 'verification');
      throw error;
    }
  },
  iterations: italianEidIterations,
  warmupIterations: italianEidWarmupIterations,
  retainRawSamples: true,
  workload: italianEidWorkloads,
  complete: completeItalianEid,
  close: (service) => service.close(),
});

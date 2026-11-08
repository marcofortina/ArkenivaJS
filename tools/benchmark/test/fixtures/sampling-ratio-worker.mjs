// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runPureWorker } from '../../pure-worker.mjs';

const capability = Symbol('sampling-ratio');
const supplied = process.env.ARKENIVA_SAMPLING_RATIO_TEST;
runPureWorker({
  name: 'sampling-ratio',
  ...(supplied === undefined ? {} : { standardSamplingRatio: JSON.parse(supplied) }),
  native: () => ({ configuredRatio: null }),
  framework: () => ({
    key: capability,
    plugin: {
      id: 'sampling-ratio',
      version: '1.0.0',
      capabilities: new Set(),
      init(context) {
        context.provide(capability, {
          configuredRatio: context.options.telemetry?.samplingRatio ?? null,
        });
      },
      close() {},
    },
  }),
  verify: (service) => ({ configuredRatio: service.configuredRatio }),
  workload: () => ({}),
});

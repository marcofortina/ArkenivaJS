// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runPureWorker } from './pure-worker.mjs';
import { nativeStreamingZip } from './compression-zip-native.mjs';
import { compressionSettings } from './compression-workload.mjs';
import {
  verifyCompressionZip,
  compressionZipFixtureFromWire,
  compressionZipWorkload,
  compressionZipObservations,
} from './compression-zip-workload.mjs';

runPureWorker({
  name: 'compression-zip',
  asynchronous: true,
  standardSamplingRatio: 0.1,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeStreamingZip,
  async framework() {
    const { dataCompressionPlugin, COMPRESSION_CAPABILITY } =
      await import('@arkenivajs/data-compression');
    return { plugin: dataCompressionPlugin(compressionSettings), key: COMPRESSION_CAPABILITY };
  },
  verify: (service, fixture) =>
    verifyCompressionZip(service, compressionZipFixtureFromWire(fixture)),
  workload: compressionZipWorkload,
  complete: compressionZipObservations,
});

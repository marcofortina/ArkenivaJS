// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runPureWorker } from './pure-worker.mjs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { nativeStreamingZip } from './compression-zip-native.mjs';
import { compressionSettings } from './compression-workload.mjs';
import { compressionZipPressureProbes } from './compression-zip-pressure.mjs';
import {
  verifyCompressionZip,
  compressionZipFixtureFromWire,
  compressionZipWorkload,
  compressionZipObservations,
} from './compression-zip-workload.mjs';

let ownedFixture;
export const compressionZipAdapter = {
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
  verify(service, fixture) {
    ownedFixture = compressionZipFixtureFromWire(fixture);
    return verifyCompressionZip(service, ownedFixture);
  },
  workload: compressionZipWorkload,
  async complete(service, plan) {
    const observed = compressionZipObservations(service, plan);
    if (plan.measure)
      observed.largePressureProbe = await compressionZipPressureProbes(service, ownedFixture);
    return observed;
  },
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(compressionZipAdapter);

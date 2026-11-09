// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { grpcPlugin, GRPC_CAPABILITY } from '@arkenivajs/grpc';
import { mtlsPlugin } from '@arkenivajs/security-mtls';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPureWorker } from './pure-worker.mjs';
import { grpcWindowOperations, grpcWindowWorkload } from './grpc-window-workload.mjs';
import {
  nativeGrpc,
  grpcSettings,
  grpcMtlsSettings,
  verifyGrpc,
  grpcWorkload,
  grpcObservations,
  closeGrpcObservations,
} from './grpc-workload.mjs';

let active, activeService;
export const grpcAdapter = {
  name: 'grpc',
  sustainedOperations: grpcWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeGrpc,
  framework: (fixture) => ({
    plugins: [mtlsPlugin(grpcMtlsSettings(fixture))],
    plugin: grpcPlugin(grpcSettings(fixture)),
    key: GRPC_CAPABILITY,
    dispose: () => closeGrpcObservations(activeService),
  }),
  verify: verifyGrpc,
  workload(service, fixture) {
    activeService = service;
    if (fixture.checkedWindow) {
      active = grpcWindowWorkload(service, fixture);
      return active.workload;
    }
    return grpcWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture?.checkedWindow
      ? active.complete(state.records)
      : grpcObservations(service, state),
  async close(service) {
    try {
      await service?.close();
    } finally {
      closeGrpcObservations(service);
    }
  },
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(grpcAdapter);

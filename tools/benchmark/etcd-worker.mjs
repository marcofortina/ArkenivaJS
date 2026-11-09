// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { COMPONENTS } from '@arkenivajs/core';
import { etcdPlugin } from '@arkenivajs/database-etcd';
import { runPureWorker } from './pure-worker.mjs';
import { etcdWindowOperations, etcdWindowWorkload } from './etcd-window-workload.mjs';
import {
  nativeEtcd,
  etcdConnection,
  verifyEtcd,
  selectEtcdProfile,
  etcdWorkload,
  completeEtcdWorkload,
  closeEtcdWorkload,
  etcdIterations,
  etcdWarmupIterations,
} from './etcd-workload.mjs';

let active, activeService;
runPureWorker({
  sustainedOperations: etcdWindowOperations,
  validateSample: (operation) => active.validate(operation),
  name: 'etcd',
  native(fixture) {
    Object.assign(fixture, selectEtcdProfile(fixture, 'BASELINE'));
    return nativeEtcd(fixture);
  },
  framework(fixture, mode) {
    Object.assign(fixture, selectEtcdProfile(fixture, mode));
    etcdConnection(fixture);
    process.env.ARKENIVA_ETCD_COMPARISON_URL = fixture.url;
    return {
      plugin: etcdPlugin(),
      key: COMPONENTS.etcd,
      dispose: () => closeEtcdWorkload(activeService),
      databases: {
        configuration: { driver: 'etcd', connectionStringEnv: 'ARKENIVA_ETCD_COMPARISON_URL' },
      },
    };
  },
  verify(service, fixture) {
    activeService = service;
    return verifyEtcd(service, fixture);
  },
  asynchronous: true,
  iterations: etcdIterations,
  warmupIterations: etcdWarmupIterations,
  retainRawSamples: true,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = etcdWindowWorkload(service, fixture);
      return active.workload;
    }
    return etcdWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeEtcdWorkload(service, state),
  close: async (service) => {
    closeEtcdWorkload(service);
    await service?.close();
  },
});

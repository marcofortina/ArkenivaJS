// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { sftpPlugin, SFTP_CAPABILITY, SSH_CAPABILITY } from '@arkenivajs/sftp';
import { runPureWorker } from './pure-worker.mjs';
import { sftpWindowOperations, sftpWindowWorkload } from './sftp-window-workload.mjs';
import {
  sftpSettings,
  nativeSftp,
  verifySftp,
  sftpWorkload,
  sftpObservations,
  closeSftpObservations,
} from './sftp-workload.mjs';

const key = Symbol('sftp-comparison');
let active, activeService;
runPureWorker({
  name: 'sftp',
  sustainedOperations: sftpWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeSftp,
  framework(fixture) {
    const owner = sftpSettings(fixture);
    return {
      plugins: [sftpPlugin(owner.settings)],
      key,
      dispose() {
        try {
          closeSftpObservations(activeService);
        } finally {
          owner.close();
        }
      },
      plugin: {
        id: 'sftp-comparison',
        version: '1.0.0',
        capabilities: new Set(),
        dependencies: ['sftp'],
        init(context) {
          context.provide(key, {
            files: context.require(SFTP_CAPABILITY),
            commands: context.require(SSH_CAPABILITY),
          });
        },
        close() {},
      },
    };
  },
  verify: verifySftp,
  workload(service, fixture) {
    activeService = service;
    if (fixture.checkedWindow) {
      active = sftpWindowWorkload(service, fixture);
      return active.workload;
    }
    return sftpWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture?.checkedWindow
      ? active.complete(state.records)
      : sftpObservations(service, state),
  async close(service) {
    try {
      await service.close();
    } finally {
      closeSftpObservations(service);
    }
  },
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPureWorker } from './pure-worker.mjs';
import { mailWindowOperations, mailWindowWorkload } from './mail-window-workload.mjs';
import {
  nativeMail,
  mailSettings,
  verifyMail,
  mailWorkload,
  mailObservations,
  closeMailObservations,
} from './mail-workload.mjs';
let active;
export const mailAdapter = {
  name: 'mail',
  sustainedOperations: mailWindowOperations,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeMail,
  async framework(fixture) {
    const { mailPlugin, MAIL_CAPABILITY } = await import('@arkenivajs/mail');
    return { plugin: mailPlugin(mailSettings(fixture)), key: MAIL_CAPABILITY };
  },
  verify: verifyMail,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = mailWindowWorkload(service, fixture);
      return active.workload;
    }
    return mailWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture?.checkedWindow
      ? active.complete(state.records)
      : mailObservations(service, state),
  close(service) {
    try {
      service.close();
    } finally {
      closeMailObservations(service);
    }
  },
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(mailAdapter);

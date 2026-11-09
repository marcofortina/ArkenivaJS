// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { COMPONENTS } from '@arkenivajs/core';
import { mysqlPlugin } from '@arkenivajs/database-mysql';
import { runPureWorker } from './pure-worker.mjs';
import {
  mysqlQueryWindowOperations,
  mysqlQueryWindowWorkload,
} from './mysql-query-window-workload.mjs';
import {
  mysqlQueryConnection,
  nativeMysqlQuery,
  verifyMysqlQuery,
  mysqlQueryWorkload,
  completeMysqlQuery,
} from './mysql-query-workload.mjs';

let active;
runPureWorker({
  sustainedOperations: mysqlQueryWindowOperations,
  validateSample: (operation) => active.validate(operation),
  name: 'mysql-query',
  retainRawSamples: true,
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  native: nativeMysqlQuery,
  framework(fixture) {
    mysqlQueryConnection(fixture);
    process.env.ARKENIVA_MYSQL_COMPARISON_URL = fixture.url;
    return {
      plugin: mysqlPlugin(),
      key: COMPONENTS.sql,
      dispose: () => active?.close(),
      databases: {
        main: { driver: 'mysql', connectionStringEnv: 'ARKENIVA_MYSQL_COMPARISON_URL', poolMax: 2 },
      },
    };
  },
  verify: verifyMysqlQuery,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = mysqlQueryWindowWorkload(service, fixture);
      return active.workload;
    }
    return mysqlQueryWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow ? active.complete(state.records) : completeMysqlQuery(service),
  close: async (service) => {
    active?.close();
    await service?.close();
  },
});

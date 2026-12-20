// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { postgresPlugin } from '@arkenivajs/database-postgres';
import { graphqlAdapter } from './graphql-worker.mjs';
import { nativeGraphql } from './graphql-workload.mjs';
import { sqlQueryConnection } from './sql-query-workload.mjs';
import { runPureWorker } from './pure-worker.mjs';
import {
  loaderOperations,
  observeLoaderDispatches,
  nativeLoaderSql,
  graphqlLoaderCorpus,
} from './graphql-loader-workload.mjs';
import { verifyGraphqlLoader, graphqlLoaderWindow } from './graphql-loader-window-workload.mjs';

let active;
const environmentName = 'ARKENIVA_GRAPHQL_LOADER_OWNED_URL';
export const graphqlLoaderAdapter = {
  name: 'graphql-loader',
  asynchronous: true,
  standardSamplingRatio: 0.1,
  sustainedOperations: loaderOperations,
  validateSample: (operation) => active.validate(operation),
  async native(fixture) {
    const observer = observeLoaderDispatches(fixture.schema);
    let sql, service;
    try {
      sql = await nativeLoaderSql(fixture);
      const corpus = graphqlLoaderCorpus(fixture, 'native', observer);
      corpus.bindSql(sql);
      service = await nativeGraphql(fixture, corpus, 4, corpus.nativeLoaders);
      return {
        ...service,
        async close() {
          active?.close();
          try {
            await service.close();
          } finally {
            try {
              await sql.close();
            } finally {
              observer.restore();
            }
          }
        },
      };
    } catch (error) {
      try {
        await service?.close();
      } finally {
        try {
          await sql?.close();
        } finally {
          observer.restore();
        }
      }
      throw error;
    }
  },
  async framework(fixture, mode) {
    sqlQueryConnection(fixture);
    assert.equal(Object.hasOwn(process.env, environmentName), false);
    const observer = observeLoaderDispatches(fixture.schema);
    process.env[environmentName] = fixture.url;
    try {
      const corpus = graphqlLoaderCorpus(fixture, 'framework', observer),
        settings = await graphqlAdapter.framework(fixture, mode, {
          corpus,
          loaders: corpus.loaders,
          databasePlugin: postgresPlugin(),
          databases: {
            main: { driver: 'postgresql', connectionStringEnv: environmentName, poolMax: 2 },
          },
          limits: {
            maxDepth: 4,
            maxCollectionItems: 100,
            maxComplexity: 5000,
            maxResultBytes: 65536,
          },
        });
      return {
        ...settings,
        async dispose() {
          active?.close();
          try {
            await settings.dispose();
          } finally {
            observer.restore();
            delete process.env[environmentName];
          }
        },
      };
    } catch (error) {
      observer.restore();
      delete process.env[environmentName];
      throw error;
    }
  },
  verify: verifyGraphqlLoader,
  workload(service, fixture) {
    active = graphqlLoaderWindow(service, fixture);
    return active.workload;
  },
  async complete(service, context) {
    assert.equal(context.measure, true);
    const observed = active.complete(context.records);
    return graphqlAdapter.complete(service, context, () => observed);
  },
  close: (service) => service.close(),
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(graphqlLoaderAdapter);

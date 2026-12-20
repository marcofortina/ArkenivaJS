// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { graphqlAdapter } from './graphql-worker.mjs';
import { nativeGraphql } from './graphql-workload.mjs';
import { runPureWorker } from './pure-worker.mjs';
import {
  depthLimit,
  graphqlDepthCorpus,
  verifyGraphqlDepth,
  graphqlDepthWorkload,
  graphqlDepthObservations,
} from './graphql-depth-workload.mjs';

export const graphqlDepthAdapter = {
  ...graphqlAdapter,
  name: 'graphql-depth',
  standardSamplingRatio: 0.1,
  native: (fixture) => nativeGraphql(fixture, graphqlDepthCorpus(fixture, 'native'), depthLimit),
  framework: (fixture, mode) =>
    graphqlAdapter.framework(fixture, mode, {
      corpus: graphqlDepthCorpus(fixture, 'framework'),
      limits: { maxDepth: depthLimit },
    }),
  verify: verifyGraphqlDepth,
  workload: graphqlDepthWorkload,
  complete: (service, context) =>
    graphqlAdapter.complete(service, context, graphqlDepthObservations),
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runPureWorker(graphqlDepthAdapter);

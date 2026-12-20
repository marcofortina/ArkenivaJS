// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { graphqlCorpus, graphqlRequest } from './graphql-workload.mjs';

export const depthLimit = 4;
export const deniedDepthQuery =
  'query DepthBudget { customer(id:"1") { related { related { related { related { id } } } } } }';
const execution = new WeakMap();

/** Use the existing owner-row corpus with one real relationship resolver as an execution control. */
export function graphqlDepthCorpus(fixture, backend) {
  assert.ok(['native', 'framework'].includes(backend));
  const corpus = graphqlCorpus(fixture),
    stats = corpus.stats,
    protocol = corpus.protocol;
  let relationshipReads = 0;
  return {
    ...corpus,
    schema: corpus.schema.replace(
      'privateNote: String }',
      'privateNote: String related: Customer }',
    ),
    resolvers: {
      ...corpus.resolvers,
      Customer: {
        related(value) {
          relationshipReads++;
          return value;
        },
      },
    },
    stats: () => ({ ...stats(), relationshipReads }),
    protocol: () => ({ ...protocol(), depthBackend: backend }),
  };
}

/** A generic validation/storage/provider failure cannot qualify as an observed depth refusal. */
export function assertDepthDenial(response, backend) {
  assert.ok(['native', 'framework'].includes(backend));
  assert.equal(response.status, 400);
  assert.ok(
    response.body && Array.isArray(response.body.errors) && response.body.errors.length === 1,
  );
  assert.ok(response.body.data === undefined || response.body.data === null);
  if (backend === 'framework')
    assert.equal(response.body.errors[0].extensions?.code, 'EK_GQL_COMPLEXITY');
  else {
    const observed =
      /^`DepthBudget query depth \(([0-9]+)\) exceeds the query depth limit of 4`$/.exec(
        response.body.errors[0].message,
      );
    assert.ok(
      observed &&
        Number.isSafeInteger(Number(observed[1])) &&
        Number(observed[1]) > depthLimit &&
        Number(observed[1]) <= 16,
    );
  }
}

export async function verifyGraphqlDepth(service, fixture) {
  const backend = service.protocol().depthBackend;
  for (const token of ['', fixture.invalidToken, fixture.foreignTenantToken])
    assert.equal(
      (await graphqlRequest(service, fixture, { query: deniedDepthQuery }, token)).status,
      401,
    );
  assert.deepEqual(service.stats(), {
    mutations: 0,
    privateReads: 0,
    receipts: 0,
    relationshipReads: 0,
  });
  for (const [token, id] of [
    [fixture.token, '1'],
    [fixture.otherTenantToken, '2'],
  ]) {
    const response = await graphqlRequest(
      service,
      fixture,
      {
        query: 'query Shallow($id:ID!) { customer(id:$id) { related { id } } }',
        operationName: 'Shallow',
        variables: { id },
      },
      token,
    );
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { data: { customer: { related: { id } } } });
  }
  const settled = service.stats();
  assert.deepEqual(settled, { mutations: 0, privateReads: 0, receipts: 0, relationshipReads: 2 });
  assertDepthDenial(
    await graphqlRequest(service, fixture, { query: deniedDepthQuery }, fixture.token),
    backend,
  );
  assert.equal((await graphqlRequest(service, fixture, { query: '{' }, fixture.token)).status, 400);
  assert.deepEqual(service.stats(), settled);
  assert.deepEqual(service.protocol().callbacks, { counter: 0, customer: 2, mutation: 0 });
  execution.set(service, { verified: service.protocol(), stats: settled, callbacks: 0 });
  return {
    rejectedCredentials: 3,
    shallowAuthorizedResponses: 2,
    actualRelationshipReads: 2,
    depthDeniedBeforeResolvers: true,
    parserNegativeControl: true,
    commonDepthLimit: depthLimit,
  };
}

export function graphqlDepthWorkload(service, fixture) {
  const state = execution.get(service);
  assert.ok(state, 'Verify the actual depth guard before preparing its workload');
  return {
    'complexity-depth-denial': async () => {
      const response = await graphqlRequest(
        service,
        fixture,
        { query: deniedDepthQuery },
        fixture.token,
      );
      assertDepthDenial(response, state.verified.depthBackend);
      assert.deepEqual(service.stats(), state.stats);
      state.callbacks++;
      return { status: 400, deniedBeforeResolver: true };
    },
  };
}

export function graphqlDepthObservations(service, { measure, records }) {
  const state = execution.get(service);
  assert.ok(state);
  const actual = service.protocol();
  assert.equal(actual.received, state.verified.received + state.callbacks);
  assert.equal(actual.completed, actual.received);
  assert.deepEqual(actual.statuses, { 200: 2, 400: 2 + state.callbacks, 401: 3 });
  assert.deepEqual(actual.callbacks, state.verified.callbacks);
  assert.deepEqual(service.stats(), state.stats);
  if (measure) {
    assert.equal(records.length, 1);
    assert.equal(records[0].operation, 'complexity-depth-denial');
    assert.equal(records[0].sampleCount, 100);
    assert.equal(records[0].warmupIterations, 20);
    assert.equal(state.callbacks, 120);
  }
  return {
    actualHttpRequests: actual.completed,
    authenticatedHttpRequests: actual.completed - 3,
    expectedGraphqlChildren: 3 + state.callbacks,
    checkedDepthCallbacks: state.callbacks,
    depthDeniedBeforeResolvers: true,
    actualResolverCallbacks: actual.callbacks,
    actualRelationshipReads: service.stats().relationshipReads,
    physicalMutations: 0,
    retainedReceipts: 0,
  };
}

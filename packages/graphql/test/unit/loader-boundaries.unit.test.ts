// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test } from 'node:test';
import type { TestContext } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import mercurius from 'mercurius';
import type { MercuriusLoaders } from 'mercurius';
import { COMPONENTS, KitError } from '@arkenivajs/core';
import type { AuthService } from '@arkenivajs/core';
import { installLoaders } from '../../dist/loaders.js';
import { capture } from '../../dist/policy.js';
import { Operation } from '../../dist/operation.js';
import { fixture, send } from '../fixture.js';

type Attack =
  'resolver-context' | 'batch-context' | 'empty' | 'oversize' | 'unknown-token' | 'coordinate';
type NativeQuery = { readonly obj: { readonly token: number } };
type NativeLoader = (
  queries: readonly NativeQuery[],
  context: object,
) => Promise<readonly unknown[]>;

/** Exercise the registered upstream callbacks, with real runtime authentication before scope ownership. */
async function nativeBoundary(t: TestContext, attack: Attack) {
  const authorityFixture = await fixture(),
    server = Fastify({ logger: false }),
    authority = authorityFixture.app.resolve<AuthService>(COMPONENTS.auth),
    scopes = new WeakMap<object, Operation>(),
    operations: Operation[] = [],
    effects = { value: 0, other: 0 },
    failures: string[] = [];
  let observed = 0,
    privateReads = 0,
    release!: () => void,
    entered!: () => void,
    capturedQueries: readonly NativeQuery[] | undefined;
  const held = new Promise<void>((done) => {
      release = done;
    }),
    captured = new Promise<void>((done) => {
      entered = done;
    }),
    parent = Object.defineProperties(
      {},
      {
        privateValue: {
          get() {
            privateReads++;
            throw new Error('Private parent must not be read');
          },
        },
        toJSON: {
          get() {
            privateReads++;
            throw new Error('Application parent must not be serialized');
          },
        },
      },
    );
  const resolvers = { Query: { item: () => parent } };
  const settings = capture({
    schema: 'type Item { value: String other: String } type Query { item: Item! }',
    resolvers,
    loaders: {
      Item: {
        value: {
          maxBatchSize: 2,
          async load(requests, context) {
            assert.equal(context.auth?.tenantId, 'tenant-a');
            assert.ok(requests.every((request) => request.parent === parent));
            effects.value++;
            if (attack === 'coordinate') await held;
            return requests.map(() => 'first-result');
          },
        },
        other: {
          maxBatchSize: 2,
          async load(requests) {
            effects.other++;
            return requests.map(() => 'other-result');
          },
        },
      },
    },
    security: { authorizeField: () => true },
  });
  try {
    await server.register(mercurius, {
      schema: settings.schema,
      resolvers,
      graphiql: false,
      jit: 0,
    });
    const define = server.graphql.defineLoaders.bind(server.graphql);
    t.mock.method(server.graphql, 'defineLoaders', (definitions: MercuriusLoaders<object>) => {
      for (const name of ['value', 'other']) {
        const definition = definitions.Item?.[name];
        assert.ok(definition && typeof definition === 'object');
        const original = definition.loader as unknown as NativeLoader;
        definition.loader = (async (queries: readonly NativeQuery[], context: object) => {
          assert.ok(queries.length > 0);
          for (const query of queries) {
            assert.deepEqual(Object.keys(query.obj), ['token']);
            assert.equal(Object.isFrozen(query.obj), true);
          }
          if (name === 'value') {
            capturedQueries = queries;
            entered();
          }
          try {
            if (attack === 'coordinate' && name === 'other') {
              await captured;
              assert.ok(capturedQueries);
              return await original(capturedQueries, context);
            }
            if (name !== 'value') return await original(queries, context);
            if (attack === 'batch-context') return await original(queries, {});
            if (attack === 'empty') return await original([], context);
            if (attack === 'oversize')
              return await original([queries[0]!, queries[0]!, queries[0]!], context);
            if (attack === 'unknown-token')
              return await original(
                queries.map(() => ({ obj: { token: Number.MAX_SAFE_INTEGER } })),
                context,
              );
            return await original(queries, context);
          } catch (error) {
            assert.ok(error instanceof KitError);
            failures.push(error.code);
            throw error;
          } finally {
            if (attack === 'coordinate' && name === 'other') release();
          }
        }) as typeof definition.loader;
      }
      define(definitions);
    });
    installLoaders(server, settings, scopes, () => {
      observed++;
    });
    server.graphql.addHook('preExecution', async (_schema, _document, context) => {
      const assertion = context.reply.request.headers.authorization;
      assert.ok(typeof assertion === 'string');
      const identity = await authority.verifyBearer(assertion),
        auth = authority.tenantFrom(identity),
        scope = new Operation(
          { requestId: context.reply.request.id, identity, auth },
          settings.security.limits,
          new AbortController().signal,
        );
      operations.push(scope);
      if (attack !== 'resolver-context') scopes.set(context, scope);
    });
    const response = await server.inject({
      method: 'POST',
      url: '/graphql',
      headers: { authorization: await authorityFixture.token() },
      payload: {
        query: attack === 'coordinate' ? '{ item { value other } }' : '{ item { value } }',
      },
    });
    const result = response.json<{
      data: { item: { value: string | null; other?: string | null } };
      errors?: unknown[];
    }>();
    assert.equal(response.statusCode, 200);
    assert.equal(result.errors?.length, 1);
    assert.equal(privateReads, 0);
    if (attack === 'coordinate') {
      assert.deepEqual(result.data, { item: { value: 'first-result', other: null } });
      assert.deepEqual(effects, { value: 1, other: 0 });
      assert.equal(observed, 1);
    } else {
      assert.deepEqual(result.data, { item: { value: null } });
      assert.deepEqual(effects, { value: 0, other: 0 });
      assert.equal(observed, 0);
    }
    assert.deepEqual(
      failures,
      attack === 'resolver-context'
        ? []
        : [attack === 'batch-context' ? 'EK_GQL_FORBIDDEN' : 'EK_GQL_EXECUTION'],
    );
  } finally {
    release();
    for (const scope of operations) scope.end();
    await Promise.all(operations.map((scope) => scope.completion));
    try {
      await server.close();
    } finally {
      await authorityFixture.close();
    }
  }
}

test(
  'Native loader adapter rejects lost resolver and scheduler contexts before application work',
  { timeout: 10000 },
  async (t) => {
    await nativeBoundary(t, 'resolver-context');
    await nativeBoundary(t, 'batch-context');
  },
);

test(
  'Native loader callbacks reject empty, oversized and unknown-token batches without parent reads',
  { timeout: 10000 },
  async (t) => {
    for (const attack of ['empty', 'oversize', 'unknown-token'] as const)
      await nativeBoundary(t, attack);
  },
);

test(
  'A real inert token for another loader coordinate cannot select that field application provider',
  { timeout: 10000 },
  async (t) => {
    await nativeBoundary(t, 'coordinate');
  },
);

test(
  'Public loader caches preserve function-parent identity without serialization and remain request scoped',
  { timeout: 10000 },
  async () => {
    let privateReads = 0,
      requestsSeen = 0,
      authorizations = 0;
    const first = () => {},
      second = () => {};
    for (const parent of [first, second])
      Object.defineProperty(parent, 'toJSON', {
        get() {
          privateReads++;
          throw new Error('Executable parents must not be serialized');
        },
      });
    const f = await fixture({
      schema: 'type Item { value: String! } type Query { items: [Item!]! }',
      resolvers: {
        Query: { items: () => [first, second, first, 'same-primitive', 'same-primitive'] },
      },
      loaders: {
        Item: {
          value: {
            async load(requests, context) {
              requestsSeen += requests.length;
              return requests.map(
                (request) =>
                  context.auth!.tenantId +
                  ':' +
                  (request.parent === first
                    ? 'first'
                    : request.parent === second
                      ? 'second'
                      : 'primitive'),
              );
            },
          },
        },
      },
      security: {
        authorizeField: ({ field }) => {
          if (field.fieldName === 'value') authorizations++;
          return true;
        },
      },
    });
    try {
      for (const tenant of ['tenant-a', 'tenant-b']) {
        const response = await send(
          f.origin,
          { query: '{ items { value } }' },
          { headers: { authorization: await f.token(tenant) } },
        );
        assert.deepEqual(response.json(), {
          data: {
            items: ['first', 'second', 'first', 'primitive', 'primitive'].map((value) => ({
              value: tenant + ':' + value,
            })),
          },
        });
      }
      assert.equal(requestsSeen, 6);
      assert.equal(authorizations, 10);
      assert.equal(privateReads, 0);
      assert.equal(f.service.stats().loaderBatches, 2);
    } finally {
      await f.close();
    }
  },
);

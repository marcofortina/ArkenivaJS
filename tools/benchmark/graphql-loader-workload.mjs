// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { GraphQLError } from 'graphql';
import pg from 'pg';
import Cursor from 'pg-cursor';
import { graphqlCorpus } from './graphql-workload.mjs';
import { nativeSqlQuery } from './sql-query-workload.mjs';

export const loaderOperations = Object.freeze(['nested-loader100']);
export const loaderQuery =
  'query OwnedLoaderCampaignQuery { customers(first:100) { id tenantId name orders(first:1) { id tenantId description } } }';

export function assertLoaderSchema(value) {
  assert.ok(
    typeof value === 'string' && /^gql_loader_[a-f0-9]{24}$/.test(value),
    'Select only the independently owned loader schema',
  );
}

/** Fixed paired statements use the real bind compiler or positional pg parameters, never SQL substitution. */
export function loaderStatements(schema) {
  assertLoaderSchema(schema);
  const marker = (name) => `/* ${schema}:${name} */ `,
    customer = `SELECT id, tenant AS "tenantId", name FROM ${schema}.customers`,
    orders = `SELECT customer_id AS id, customer_id AS "customerId", tenant AS "tenantId", description FROM ${schema}.orders`;
  return {
    parents: {
      marker: marker('parents'),
      text: marker('parents') + customer + ' WHERE tenant = :tenant ORDER BY id LIMIT :count',
      native: marker('parents') + customer + ' WHERE tenant = $1 ORDER BY id LIMIT $2',
      parameters: ['tenant', 'count'],
    },
    lookup: {
      marker: marker('lookup'),
      text: marker('lookup') + customer + ' WHERE tenant = :tenant AND id = :id',
      native: marker('lookup') + customer + ' WHERE tenant = $1 AND id = $2',
      parameters: ['tenant', 'id'],
    },
    orders: {
      marker: marker('orders'),
      text:
        marker('orders') +
        orders +
        ' WHERE tenant = :tenant AND customer_id IN (SELECT value::integer FROM jsonb_array_elements_text(CAST(:ids AS jsonb))) ORDER BY customer_id',
      native:
        marker('orders') +
        orders +
        ' WHERE tenant = $1 AND customer_id IN (SELECT value::integer FROM jsonb_array_elements_text(CAST($2 AS jsonb))) ORDER BY customer_id',
      parameters: ['tenant', 'ids'],
    },
  };
}

/** Observe actual public pg.Client dispatch while preserving arguments, this, results and errors. */
export function observeLoaderDispatches(schema) {
  const statements = loaderStatements(schema),
    descriptor = Object.getOwnPropertyDescriptor(pg.Client.prototype, 'query'),
    counts = { parents: 0, lookup: 0, orders: 0, resets: 0 };
  assert.equal(typeof descriptor.value, 'function');
  const original = descriptor.value;
  let restored = false;
  function observed(...args) {
    const value = args[0],
      text =
        typeof value === 'string'
          ? value
          : value && typeof value === 'object'
            ? Object.getOwnPropertyDescriptor(value, 'text')?.value
            : undefined;
    if (typeof text === 'string') {
      for (const [kind, statement] of Object.entries(statements))
        if (text.startsWith(statement.marker)) counts[kind]++;
      if (text === 'DISCARD ALL') counts.resets++;
    }
    return Reflect.apply(original, this, args);
  }
  Object.defineProperty(pg.Client.prototype, 'query', { ...descriptor, value: observed });
  return {
    snapshot: () => ({ ...counts }),
    restore() {
      if (restored) return;
      assert.equal(pg.Client.prototype.query, observed, 'The owned pg observer was replaced');
      Object.defineProperty(pg.Client.prototype, 'query', descriptor);
      restored = true;
    },
  };
}

/** Match the existing verified pool, session reset, UTF8 and bounded cursor policy for this fixed corpus. */
export async function nativeLoaderSql(fixture) {
  const statements = loaderStatements(fixture.schema),
    owner = await nativeSqlQuery(fixture),
    pool = owner.native();
  const select = async (name, statement, one) => {
    assert.equal(name, 'main');
    const selected = Object.values(statements).find((item) => item.text === statement.text);
    assert.ok(selected, 'The native reference accepts only its reviewed bound statements');
    assert.equal(one, selected === statements.lookup);
    assert.deepEqual(Object.keys(statement.bindings).sort(), [...selected.parameters].sort());
    const client = await pool.connect();
    let cursor;
    try {
      await client.query('DISCARD ALL');
      await client.query("SET client_encoding TO 'UTF8'; SET standard_conforming_strings TO on");
      cursor = client.query(
        new Cursor(
          selected.native,
          selected.parameters.map((key) => statement.bindings[key]),
        ),
      );
      const rows = await cursor.read(one ? 2 : 101);
      assert.ok(rows.length <= (one ? 1 : 100), 'The native reference exceeds its fixed row bound');
      return rows;
    } finally {
      try {
        await cursor?.close();
      } finally {
        client.release();
      }
    }
  };
  return {
    query: async (name, statement) => ({ rows: await select(name, statement, false) }),
    queryOne: async (name, statement) => (await select(name, statement, true))[0] ?? null,
    native(name) {
      assert.equal(name, 'main');
      return pool;
    },
    close: () => owner.close(),
  };
}

export function loaderPage(value) {
  if (!Number.isSafeInteger(value) || value < 1 || value > 100)
    throw new GraphQLError('The owned loader page limit is exceeded', {
      extensions: { code: 'EK_GQL_COMPLEXITY' },
    });
  return value;
}

/** One ordinary request-scoped upstream loader obtains all 100 child rows in one real SQL query. */
export function graphqlLoaderCorpus(fixture, backend, dispatch) {
  assert.ok(['native', 'framework'].includes(backend));
  const statements = loaderStatements(fixture.schema),
    base = graphqlCorpus(fixture);
  let sql,
    batches = 0,
    parents = 0,
    privateGetterReads = 0;
  const authorized = (context, _mutation, parent, field) => {
    if (!base.authorized(context)) return false;
    if (!field || field.parentType === 'Query') return true;
    return parent?.tenantId === context.auth.tenantId;
  };
  const tenant = (context) => {
    assert.ok(authorized(context), 'The loader requires the actually authenticated tenant');
    return context.auth.tenantId;
  };
  const decorated = (row) =>
    row === null
      ? null
      : Object.defineProperty({ ...row }, 'privateNote', {
          // Stock Mercurius serializes enumerable parent properties even with cache disabled.
          // Keep this shared field-denial canary outside its ordinary parent-key projection.
          enumerable: false,
          get() {
            privateGetterReads++;
            return fixture.privateMarker;
          },
        });
  const load = async (requests, context) => {
    assert.ok(Array.isArray(requests) && requests.length >= 1 && requests.length <= 100);
    const owner = tenant(context),
      ids = requests.map((request) => {
        assert.ok(request.parent.tenantId === owner, 'A foreign parent reached the owned loader');
        loaderPage(request.args.first);
        return request.parent.id;
      });
    batches++;
    parents += requests.length;
    const result = await sql.query(
      'main',
      {
        text: statements.orders.text,
        bindings: { tenant: owner, ids: JSON.stringify(ids) },
      },
      { signal: context.signal, maxRows: 100 },
    );
    const grouped = new Map();
    for (const row of result.rows) {
      assert.ok(row.tenantId === owner, 'A foreign order reached the owned loader');
      const group = grouped.get(row.customerId) ?? [];
      group.push(row);
      grouped.set(row.customerId, group);
    }
    return requests.map((request) =>
      (grouped.get(request.parent.id) ?? []).slice(0, request.args.first),
    );
  };
  const field = (name, type) => (parent, _args, context) => {
    assert.ok(
      authorized(context, false, parent, { parentType: type }),
      'The owned row is outside the authenticated tenant',
    );
    return parent[name];
  };
  const corpus = {
    ...base,
    schema:
      'type Customer { id: ID! tenantId: String! name: String! privateNote: String orders(first:Int!): [Order!]! } type Order { id: ID! tenantId: String! description: String! } type Query { customers(first:Int!): [Customer!]! customer(id:Int!): Customer }',
    authorized,
    bindSql(value) {
      assert.equal(sql, undefined);
      sql = value;
    },
    resolvers: {
      Query: {
        customers: async (_parent, args, context) => {
          const count = loaderPage(args.first),
            owner = tenant(context);
          const result = await sql.query(
            'main',
            { text: statements.parents.text, bindings: { tenant: owner, count } },
            { signal: context.signal, maxRows: 100 },
          );
          return result.rows.map(decorated);
        },
        customer: async (_parent, args, context) => {
          assert.ok(Number.isSafeInteger(args.id) && args.id > 0 && args.id <= 10000);
          return decorated(
            await sql.queryOne(
              'main',
              { text: statements.lookup.text, bindings: { tenant: tenant(context), id: args.id } },
              { signal: context.signal },
            ),
          );
        },
      },
      Customer: {
        id: field('id', 'Customer'),
        tenantId: field('tenantId', 'Customer'),
        name: field('name', 'Customer'),
      },
      Order: {
        id: field('id', 'Order'),
        tenantId: field('tenantId', 'Order'),
        description: field('description', 'Order'),
      },
    },
    loaders: { Customer: { orders: { maxBatchSize: 100, load } } },
    nativeLoaders: {
      Customer: {
        orders: {
          loader: (requests, context) =>
            load(
              requests.map((request) => ({ parent: request.obj, args: request.params })),
              context,
            ),
          opts: { cache: false },
        },
      },
    },
    stats: () => {
      const pool = sql?.native('main');
      return {
        privateGetterReads,
        loaderBatches: batches,
        loaderParents: parents,
        nativeDispatch: dispatch.snapshot(),
        pool: pool
          ? { total: pool.totalCount, idle: pool.idleCount, waiting: pool.waitingCount }
          : null,
      };
    },
    protocol: () => ({ ...base.protocol(), loaderBackend: backend }),
  };
  return corpus;
}

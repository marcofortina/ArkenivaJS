// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { request as httpsRequest, Agent as HttpsAgent } from 'node:https';
import { request as httpRequest, Agent as HttpAgent } from 'node:http';
import { Writable } from 'node:stream';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { fixtureAdmission, fixtureLimit, guardFixture } from './fixture-admission.mjs';
import mercurius from 'mercurius';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { GraphQLError } from 'graphql';
import { COMPONENTS, createApplication } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { securityPlugin } from '@arkenivajs/security';
import { loggingPlugin } from '@arkenivajs/logging';
import { postgresPlugin } from '@arkenivajs/database-postgres';
import { graphqlPlugin, GRAPHQL_CAPABILITY } from '@arkenivajs/graphql';
import { meteringPlugin, createJsonlExporter } from '@arkenivajs/metering';
import { telemetryPlugin } from '@arkenivajs/telemetry';
import { nativeSqlQuery } from './sql-query-workload.mjs';
import { captureGraphqlH2Usage } from './graphql-h2-evidence.mjs';
import { graphqlSustainedUsagePolicy } from './graphql-sustained-policy.mjs';

const schemaText =
  'type Order { description: String! } type Customer { id: Int! orders(first: Int!): [Order!]! privateNote: String } type Chain { next: Chain leaf: String! } type Query { ping: String! customers(first: Int!): [Customer!]! chain: Chain } type Mutation { act(key: ID!, fail: Boolean): String! }';
export const graphqlSustainedDocuments = Object.freeze({
  simple: '{ ping }',
  nested:
    'query Owned($first:Int!){ customers(first:$first){ id orders(first:1){ description } } }',
  mutation: 'mutation Owned($key:ID!,$fail:Boolean){ act(key:$key,fail:$fail) }',
  depth: '{ chain { next { next { next { leaf } } } } }',
});
const clients = new WeakMap();

/** Observe actual native ClientRequest retirement, independently of logical workload slots. */
export function createGraphqlSustainedClient(protocol, concurrency) {
  assert.ok(['http', 'https'].includes(protocol));
  assert.ok(
    Number.isSafeInteger(concurrency) &&
      ((concurrency >= 1 && concurrency <= 16) || [100, 500, 1000].includes(concurrency)),
  );
  const Agent = protocol === 'https' ? HttpsAgent : HttpAgent;
  const agent = new Agent({
    keepAlive: true,
    maxSockets: concurrency,
    maxFreeSockets: concurrency,
  });
  const state = { active: new Set() };
  const reset = () => {
    assert.equal(
      state.active.size,
      0,
      'Physical GraphQL requests must retire before resetting observations',
    );
    Object.assign(state, {
      started: 0,
      completed: 0,
      errors: 0,
      peakInFlight: 0,
      peakAgentQueued: 0,
      peakActiveSockets: 0,
      statuses: {},
    });
  };
  reset();
  clients.set(agent, state);
  const snapshot = () => ({
    configuredMaxSockets: agent.maxSockets,
    started: state.started,
    completed: state.completed,
    errors: state.errors,
    inFlight: state.active.size,
    peakInFlight: state.peakInFlight,
    peakAgentQueued: state.peakAgentQueued,
    peakActiveSockets: state.peakActiveSockets,
    statuses: { ...state.statuses },
  });
  return { agent, snapshot, reset, close: () => agent.destroy() };
}

function observeClientQueue(agent, state) {
  const queued = Object.values(agent.requests).reduce((sum, rows) => sum + rows.length, 0),
    sockets = Object.values(agent.sockets).reduce((sum, rows) => sum + rows.length, 0);
  state.peakAgentQueued = Math.max(state.peakAgentQueued, queued);
  state.peakActiveSockets = Math.max(state.peakActiveSockets, sockets);
}

/** Count actual pg.Client dispatch without changing SQL or manufacturing query results. */
function observeDispatch(marker) {
  const descriptor = Object.getOwnPropertyDescriptor(pg.Client.prototype, 'query');
  const original = descriptor.value;
  let businessStatements = 0;
  function counted(...args) {
    const input = args[0],
      text = typeof input === 'string' ? input : input?.text;
    if (typeof text === 'string' && text.includes(marker)) businessStatements++;
    return Reflect.apply(original, this, args);
  }
  Object.defineProperty(pg.Client.prototype, 'query', { ...descriptor, value: counted });
  return {
    count: () => businessStatements,
    close() {
      assert.equal(
        pg.Client.prototype.query,
        counted,
        'The owned pg observation must not replace a foreign observer',
      );
      Object.defineProperty(pg.Client.prototype, 'query', descriptor);
    },
  };
}

/** Native and wrapped paths use the same declared SQL, data, predicates and pool limit. */
export async function createGraphqlSustainedServer(fixture, mode, options) {
  assert.match(fixture.schema, /^gqlbench_[a-f0-9]{24}$/);
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  assert.ok(['http', 'https'].includes(options.protocol));
  const enabled = ['STANDARD', 'DETAILED'].includes(mode),
    marker = `/* ${fixture.schema} */`,
    observer = observeDispatch(marker),
    variable = 'ARKENIVA_GRAPHQL_SUSTAINED_DATABASE',
    prior = process.env[variable],
    client = createGraphqlSustainedClient(options.protocol, options.concurrency ?? 16),
    agent = client.agent;
  let app,
    server,
    database,
    usageExporter,
    service,
    origin,
    privateReads = 0,
    callbacks = 0,
    received = 0,
    completed = 0,
    logFailure = false,
    technical = null,
    closed = false;
  // Capture real SDK counters before cleanup even when flush or usage validation rejects.
  const instrumentationSnapshot = () => ({
    telemetry: enabled ? app.telemetry.stats() : null,
    meter: enabled ? app.meter.stats() : null,
    technical,
    logFailure,
  });
  const statuses = {},
    statements = {
      customers: {
        named: `SELECT id FROM ${fixture.schema}.customers WHERE tenant=:tenant ORDER BY id LIMIT :first`,
        native: `SELECT id FROM ${fixture.schema}.customers WHERE tenant=$1 ORDER BY id LIMIT $2`,
        keys: ['tenant', 'first'],
      },
      orders: {
        named: `SELECT customer_id,description FROM ${fixture.schema}.orders WHERE tenant=:tenant AND customer_id IN (SELECT value::integer FROM jsonb_array_elements_text(CAST(:ids AS jsonb))) ORDER BY customer_id`,
        native: `SELECT customer_id,description FROM ${fixture.schema}.orders WHERE tenant=$1 AND customer_id IN (SELECT value::integer FROM jsonb_array_elements_text(CAST($2 AS jsonb))) ORDER BY customer_id`,
        keys: ['tenant', 'ids'],
      },
      insert: {
        named: `INSERT INTO ${fixture.schema}.receipts(tenant,key) VALUES (:tenant,:key) ON CONFLICT DO NOTHING RETURNING result::text`,
        native: `INSERT INTO ${fixture.schema}.receipts(tenant,key) VALUES ($1,$2) ON CONFLICT DO NOTHING RETURNING result::text`,
        keys: ['tenant', 'key'],
      },
      receipt: {
        named: `SELECT result::text FROM ${fixture.schema}.receipts WHERE tenant=:tenant AND key=:key`,
        native: `SELECT result::text FROM ${fixture.schema}.receipts WHERE tenant=$1 AND key=$2`,
        keys: ['tenant', 'key'],
      },
    };
  const observeServer = (native) => {
    native.addHook('onRequest', async () => {
      received++;
    });
    native.addHook('onResponse', async (_request, reply) => {
      completed++;
      statuses[reply.statusCode] = (statuses[reply.statusCode] ?? 0) + 1;
    });
  };
  const dispatch = async (name, values, signal) => {
    const statement = statements[name];
    assert.ok(statement);
    return mode === 'BASELINE'
      ? (
          await database.native().query(
            marker + ' ' + statement.native,
            statement.keys.map((key) => values[key]),
          )
        ).rows
      : (
          await app.sql.query(
            'main',
            { text: marker + ' ' + statement.named, bindings: values },
            { signal },
          )
        ).rows;
  };
  const tenant = (context, write = false) => {
    assert.ok(context.auth && fixture.tenants.includes(context.auth.tenantId));
    if (!context.identity.scopes.includes(write ? 'orders:write' : 'orders:read'))
      throw new GraphQLError('The owned action is forbidden');
    return context.auth.tenantId;
  };
  const resolvers = {
    Query: {
      ping(_parent, _args, context) {
        callbacks++;
        tenant(context);
        return 'pong';
      },
      async customers(_parent, args, context) {
        callbacks++;
        const owner = tenant(context);
        assert.ok(Number.isSafeInteger(args.first) && args.first >= 1 && args.first <= 100);
        return (
          await dispatch('customers', { tenant: owner, first: args.first }, context.signal)
        ).map((row) =>
          // Native Mercurius serializes enumerable parent data to build loader keys.
          Object.defineProperty({ ...row }, 'privateNote', {
            enumerable: false,
            get() {
              privateReads++;
              return 'owned-private-note';
            },
          }),
        );
      },
      chain(_parent, _args, context) {
        callbacks++;
        tenant(context);
        return {
          leaf: 'owned',
          next: { leaf: 'owned', next: { leaf: 'owned', next: { leaf: 'owned' } } },
        };
      },
    },
    Mutation: {
      async act(_parent, args, context) {
        callbacks++;
        const owner = tenant(context, true);
        if (args.fail) throw new GraphQLError('The owned application action was rejected');
        assert.ok(typeof args.key === 'string' && /^[a-f0-9-]{36}$/.test(args.key));
        const values = { tenant: owner, key: args.key };
        const inserted = await dispatch('insert', values, context.signal);
        const result = inserted[0] ?? (await dispatch('receipt', values, context.signal))[0];
        assert.equal(typeof result?.result, 'string');
        return result.result;
      },
    },
  };
  const load = async (requests, context) => {
    const owner = tenant(context),
      ids = requests.map((request) => request.parent.id);
    assert.ok(ids.length >= 1 && ids.length <= 100);
    assert.ok(requests.every((request) => request.args.first === 1));
    const rows = await dispatch(
      'orders',
      { tenant: owner, ids: JSON.stringify(ids) },
      context.signal,
    );
    const groups = new Map(
      rows.map((row) => [row.customer_id, [{ description: row.description }]]),
    );
    return ids.map((id) => groups.get(id) ?? []);
  };
  const sink = new Writable({
    write(chunk, _encoding, done) {
      if (
        [
          ...fixture.tokens,
          fixture.readOnlyToken,
          fixture.invalidToken,
          fixture.databaseUrl,
          'private-order-',
          'owned-private-note',
        ].some((value) => chunk.includes(value))
      )
        logFailure = true;
      done();
    },
  });
  const close = async () => {
    if (closed) return;
    closed = true;
    agent.destroy();
    try {
      if (app) await app.stop();
      else if (server) await server.close();
    } finally {
      try {
        await database?.close();
      } finally {
        try {
          await usageExporter?.close();
        } finally {
          observer.close();
          sink.destroy();
          if (prior === undefined) delete process.env[variable];
          else process.env[variable] = prior;
        }
      }
    }
  };
  try {
    if (enabled)
      usageExporter = await createJsonlExporter({
        workspace: options.directory,
        path: 'usage.jsonl',
        maxFileBytes: graphqlSustainedUsagePolicy.maxFileBytes,
        retainedFiles: graphqlSustainedUsagePolicy.retainedFiles,
      });
    if (mode === 'BASELINE') {
      database = await nativeSqlQuery({ url: fixture.databaseUrl });
      server = Fastify({
        logger: false,
        bodyLimit: 8192,
        ...(options.protocol === 'https'
          ? {
              https: {
                key: await readFile(fixture.privateKeyFile),
                cert: await readFile(fixture.certificateFile),
                minVersion: 'TLSv1.3',
              },
            }
          : {}),
      });
      const keys = createRemoteJWKSet(new URL('/keys', fixture.issuer));
      await server.register(rateLimit, fixtureLimit('sustained'));
      guardFixture(server);
      server.decorateRequest('ownedContext', null);
      server.addHook('preValidation', async (request, reply) => {
        try {
          assert.match(request.headers.authorization ?? '', /^Bearer [^\s]+$/);
          const { payload } = await jwtVerify(request.headers.authorization.slice(7), keys, {
            issuer: fixture.issuer,
            audience: fixture.audience,
            algorithms: ['RS256'],
            requiredClaims: ['sub', 'exp', 'tenant_id'],
          });
          assert.ok(fixture.tenants.includes(payload.tenant_id));
          const scopes = typeof payload.scope === 'string' ? payload.scope.split(' ') : [];
          assert.ok(scopes.includes('orders:read'));
          request.ownedContext = { auth: { tenantId: payload.tenant_id }, identity: { scopes } };
        } catch {
          return reply.code(401).send({ errors: [{ message: 'Authentication required' }] });
        }
      });
      await server.register(mercurius, {
        schema: schemaText,
        resolvers: {
          ...resolvers,
          Customer: {
            privateNote() {
              throw new GraphQLError('The owned field is forbidden');
            },
          },
        },
        loaders: {
          Customer: {
            orders: (requests, context) =>
              load(
                requests.map((request) => ({ parent: request.obj, args: request.params })),
                context,
              ),
          },
        },
        context: (request) => request.ownedContext,
        graphiql: false,
        jit: 0,
        queryDepth: 3,
      });
      observeServer(server);
      origin = await server.listen({ host: '127.0.0.1', port: 0 });
    } else {
      process.env[variable] = fixture.databaseUrl;
      app = await createApplication({
        service: { name: 'graphql-sustained', version: '1.0.0', environment: 'test' },
        http: {
          protocol: options.protocol,
          host: '127.0.0.1',
          port: 0,
          ...(options.protocol === 'https'
            ? {
                tls: {
                  privateKeyFile: fixture.privateKeyFile,
                  certificateFile: fixture.certificateFile,
                  minVersion: 'TLSv1.3',
                },
              }
            : {}),
        },
        security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
        databases: { main: { driver: 'postgresql', connectionStringEnv: variable, poolMax: 2 } },
        ...(enabled
          ? {
              telemetry: { mode: mode.toLowerCase(), samplingRatio: mode === 'STANDARD' ? 0.1 : 1 },
              metering: { enabled: true, exporter: 'jsonl', path: 'usage.jsonl' },
            }
          : {}),
        plugins: [
          loggingPlugin({ destination: sink }),
          securityPlugin({
            jwksUrl: fixture.issuer + '/keys',
            allowInsecureLoopback: true,
            authorizeTenant: (_identity, value) => fixture.tenants.includes(value),
          }),
          postgresPlugin(),
          ...(enabled
            ? [
                telemetryPlugin({
                  endpoint: options.collector,
                  allowInsecureLoopback: true,
                  exportIntervalMs: 1000,
                  exportTimeoutMs: 1000,
                  labelValues: { route: ['/graphql', 'unmatched'] },
                }),
                meteringPlugin({
                  workspace: options.directory,
                  dependencies: ['telemetry'],
                  exporter: usageExporter,
                }),
              ]
            : []),
          apiPlugin({
            dependencies: [
              'security',
              'database-postgres',
              ...(enabled ? ['telemetry', 'metering'] : []),
            ],
          }),
          fixtureAdmission(COMPONENTS.api, 'sustained'),
          graphqlPlugin({
            schema: schemaText,
            resolvers,
            loaders: { Customer: { orders: { maxBatchSize: 100, load } } },
            security: {
              auth: { required: true, scopes: ['orders:read'] },
              authorizeField: ({ context, field }) =>
                field.fieldName !== 'privateNote' &&
                !!context.auth &&
                context.identity.scopes.includes(
                  field.operation === 'mutation' ? 'orders:write' : 'orders:read',
                ),
              limits: {
                maxDepth: 3,
                maxDocumentBytes: 4096,
                maxVariablesBytes: 1024,
                maxResultBytes: 131072,
                maxComplexity: 2000,
              },
            },
          }),
          {
            id: 'graphql-sustained-observation',
            version: '1.0.0',
            capabilities: new Set(),
            dependencies: ['api', 'graphql'],
            init(context) {
              observeServer(context.require(COMPONENTS.api).native());
            },
            close() {},
          },
        ],
      });
      await app.start();
      server = app.resolve(COMPONENTS.api).native();
      service = app.resolve(GRAPHQL_CAPABILITY);
      origin = app.resolve(COMPONENTS.api).address();
    }
    return {
      mode,
      origin,
      agent,
      clientSnapshot: client.snapshot,
      resetClientObservations: client.reset,
      protocol: options.protocol,
      stats: () => ({
        businessStatements: observer.count(),
        callbacks,
        privateReads,
        received,
        completed,
        statuses: { ...statuses },
        graphql: service?.stats() ?? null,
        client: client.snapshot(),
      }),
      async complete() {
        technical = null;
        if (!enabled) return instrumentationSnapshot();
        await app.meter.flush();
        await app.telemetry.flush();
        const usage = await captureGraphqlH2Usage(
          options.directory,
          [
            ...fixture.tokens,
            fixture.readOnlyToken,
            fixture.invalidToken,
            fixture.databaseUrl,
            'private-order-',
            'owned-private-note',
          ],
          graphqlSustainedUsagePolicy.maximumRows,
          graphqlSustainedUsagePolicy.maximumBytes,
        );
        const expected = completed - (statuses[401] ?? 0),
          meter = app.meter.stats();
        assert.equal(usage.httpParents, expected);
        assert.equal(usage.graphqlChildren, expected);
        assert.equal(usage.rows, meter.enqueued);
        assert.equal(usage.rows, meter.exported);
        assert.equal(app.meter.snapshot().activeSessions, 0);
        technical = {
          httpParents: usage.httpParents,
          graphqlChildren: usage.graphqlChildren,
          correctlyParented: usage.correctlyParented,
          duplicateChildByteCounters: 0,
          usageRows: usage.rows,
          usageBytes: usage.bytes,
          usageMembers: usage.members,
          usageSha256: usage.sha256,
        };
        return instrumentationSnapshot();
      },
      instrumentationSnapshot,
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}

/** Public wire requests never disable certificate or hostname verification. */
export function graphqlSustainedRequest(
  server,
  fixture,
  body,
  { token = fixture.tokens[0], wrongName = false, untrusted = false } = {},
) {
  const secure = server.protocol === 'https',
    encoded = JSON.stringify(body),
    state = clients.get(server.agent);
  assert.ok(state, 'GraphQL wire requests require the owned observed client');
  assert.ok(Buffer.byteLength(encoded) <= 8192);
  return new Promise((resolve, reject) => {
    let result, failure;
    const client = (secure ? httpsRequest : httpRequest)(
      server.origin + '/graphql',
      {
        method: 'POST',
        agent: server.agent,
        ...(secure
          ? {
              ca: untrusted ? [] : Buffer.from(fixture.ca, 'base64'),
              rejectUnauthorized: true,
              servername: wrongName ? 'wrong.invalid' : 'localhost',
              minVersion: 'TLSv1.3',
            }
          : {}),
        headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
        signal: AbortSignal.timeout(10000),
      },
      (response) => {
        const chunks = [];
        let bytes = 0;
        state.statuses[response.statusCode] = (state.statuses[response.statusCode] ?? 0) + 1;
        response.on('error', (error) => {
          failure ??= error;
          client.destroy(error);
        });
        response.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > 131072)
            client.destroy(new Error('The owned GraphQL response exceeded capacity'));
          else chunks.push(chunk);
        });
        response.once('end', () => {
          try {
            result = {
              status: response.statusCode,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            };
          } catch (error) {
            failure ??= error;
            client.destroy(error);
          }
        });
      },
    );
    state.started++;
    state.active.add(client);
    state.peakInFlight = Math.max(state.peakInFlight, state.active.size);
    observeClientQueue(server.agent, state);
    client.once('socket', () => observeClientQueue(server.agent, state));
    client.once('error', (error) => {
      failure ??= error;
    });
    client.once('close', () => {
      state.active.delete(client);
      observeClientQueue(server.agent, state);
      if (failure || !result) {
        state.errors++;
        reject(failure ?? new Error('The owned GraphQL request closed before a complete response'));
      } else {
        state.completed++;
        resolve(result);
      }
    });
    client.end(encoded);
  });
}

export async function graphqlSustainedCycle(
  server,
  fixture,
  scenario,
  tenantIndex = 0,
  failure = false,
  key = randomUUID(),
) {
  const token = fixture.tokens[tenantIndex];
  if (scenario === 'simple-query') {
    const response = await graphqlSustainedRequest(
      server,
      fixture,
      { query: graphqlSustainedDocuments.simple },
      { token },
    );
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { data: { ping: 'pong' } });
  } else if (scenario === 'nested-loader') {
    const before = server.stats().businessStatements;
    const response = await graphqlSustainedRequest(
      server,
      fixture,
      { query: graphqlSustainedDocuments.nested, variables: { first: 100 } },
      { token },
    );
    assert.equal(response.status, 200);
    assert.equal(response.body.errors, undefined);
    assert.deepEqual(
      response.body.data.customers,
      Array.from({ length: 100 }, (_, index) => ({
        id: index + 1,
        orders: [{ description: fixture.tenants[tenantIndex] + '-private-order-' + (index + 1) }],
      })),
    );
    // Exact per-request deltas are checked only in serial verification; aggregate counts cover concurrent work.
    return { statementsBefore: before };
  } else if (scenario === 'mutation') {
    const body = { query: graphqlSustainedDocuments.mutation, variables: { key, fail: failure } };
    const first = await graphqlSustainedRequest(server, fixture, body, { token });
    if (failure) {
      assert.equal(first.status, 200);
      assert.ok(first.body.errors?.length);
      return;
    }
    assert.equal(first.status, 200);
    assert.equal(typeof first.body.data?.act, 'string');
    const retry = await graphqlSustainedRequest(server, fixture, body, { token });
    assert.deepEqual(retry.body, first.body);
    return first.body.data.act;
  } else {
    assert.equal(scenario, 'depth-denial');
    const response = await graphqlSustainedRequest(
      server,
      fixture,
      { query: graphqlSustainedDocuments.depth },
      { token },
    );
    assert.ok([200, 400].includes(response.status));
    assert.ok(response.body.errors?.length);
    assert.equal(response.body.data ?? null, null);
    if (server.mode === 'BASELINE')
      assert.ok(
        response.body.errors.some((error) =>
          /query depth.*exceeds the query depth limit/.test(error.message),
        ),
      );
    else
      assert.ok(
        response.body.errors.some((error) => error.extensions?.code === 'EK_GQL_COMPLEXITY'),
      );
  }
}

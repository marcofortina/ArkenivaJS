// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Writable } from 'node:stream';
import { setImmediate } from 'node:timers/promises';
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
import { graphqlPlugin } from '@arkenivajs/graphql';
import { telemetryPlugin } from '@arkenivajs/telemetry';
import { meteringPlugin, createJsonlExporter } from '@arkenivajs/metering';
import { createIssuer } from './http-issuer.mjs';
import { createHttpTlsFixture, observeHttpsServer } from './http-tls.mjs';
import { graphqlH2Request } from './graphql-h2-client.mjs';
import { captureGraphqlH2Usage } from './graphql-h2-evidence.mjs';

const schema =
  'type Branch { next: Branch leaf: String! } type Query { ping: String! privateNote: String branch: Branch }';
export const graphqlH2Modes = Object.freeze(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);
export const graphqlH2PrivateValues = (fixture) => [
  ...fixture.tokens,
  fixture.invalidToken,
  fixture.foreignToken,
  fixture.unscopedToken,
  'owned-h2-private-note',
];

/** One issuer and certificate are reused by both protocol selections, without global trust changes. */
export async function createGraphqlH2Fixture() {
  let issuer, tls;
  const close = async () => {
    try {
      await issuer?.close();
    } finally {
      await tls?.close();
    }
  };
  try {
    issuer = await createIssuer();
    tls = await createHttpTlsFixture();
    const tenants = ['owned-h2-first', 'owned-h2-second'];
    const tokens = await Promise.all(
      tenants.map((tenant) =>
        issuer.token({ claims: { tenant_id: tenant, scope: 'graphql:read' } }),
      ),
    );
    const parts = tokens[0].split('.');
    parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
    return {
      fixture: {
        issuer: issuer.origin,
        audience: issuer.audience,
        tenants,
        tokens,
        invalidToken: parts.join('.'),
        foreignToken: await issuer.token({
          claims: { tenant_id: 'owned-h2-foreign', scope: 'graphql:read' },
        }),
        unscopedToken: await issuer.token({ claims: { tenant_id: tenants[0], scope: '' } }),
        privateKeyFile: tls.privateKeyFile,
        certificateFile: tls.certificateFile,
        ca: (await readFile(tls.certificateFile)).toString('base64'),
      },
      issuerObservations: issuer.observations,
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}

/** Public framework composition and direct upstream execution share the protected scalar application. */
export async function createGraphqlH2Server(fixture, mode, options) {
  assert.ok(graphqlH2Modes.includes(mode));
  assert.ok(['http2', 'http1-fallback'].includes(options.transport));
  const enabled = ['STANDARD', 'DETAILED'].includes(mode);
  let exporter,
    app,
    native,
    wire,
    origin,
    callbacks = 0,
    logFailure = false,
    closed = false;
  const tenantCallbacks = [0, 0];
  const sink = new Writable({
    write(chunk, _encoding, done) {
      if (graphqlH2PrivateValues(fixture).some((value) => chunk.includes(value))) logFailure = true;
      done();
    },
  });
  const owner = (context) => {
    const index = fixture.tenants.indexOf(context.auth?.tenantId);
    if (index < 0 || !context.identity?.scopes.includes('graphql:read'))
      throw new GraphQLError('The owned GraphQL operation is forbidden');
    return index;
  };
  const resolvers = {
    Query: {
      ping(_parent, _args, context) {
        const index = owner(context);
        callbacks++;
        tenantCallbacks[index]++;
        return 'pong-' + index;
      },
      privateNote() {
        throw new GraphQLError('The owned GraphQL field is forbidden');
      },
      branch(_parent, _args, context) {
        owner(context);
        callbacks++;
        return {
          leaf: 'leaf',
          next: { leaf: 'leaf', next: { leaf: 'leaf', next: { leaf: 'leaf' } } },
        };
      },
    },
  };
  const observe = (server) => {
    wire = observeHttpsServer(server.server, {
      http2: true,
      expectedHttpVersion: options.transport === 'http2' ? '2.0' : '1.1',
    });
  };
  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      if (app) await app.stop();
      else await native?.close();
    } finally {
      try {
        await wire?.waitForSessionRetirement();
      } finally {
        try {
          wire?.close();
        } finally {
          try {
            await exporter?.close();
          } finally {
            sink.destroy();
          }
        }
      }
    }
  };
  try {
    if (enabled && options.usageRotation) {
      assert.ok(
        Object.keys(options.usageRotation).every((key) =>
          ['maxFileBytes', 'retainedFiles', 'rotationIntervalMs'].includes(key),
        ),
      );
      exporter = await createJsonlExporter({
        workspace: options.directory,
        path: 'usage.jsonl',
        ...options.usageRotation,
      });
    }
    if (mode === 'BASELINE') {
      native = Fastify({
        logger: false,
        bodyLimit: 4096,
        http2: true,
        https: {
          key: await readFile(fixture.privateKeyFile),
          cert: await readFile(fixture.certificateFile),
          minVersion: 'TLSv1.3',
          allowHTTP1: true,
        },
      });
      const keys = createRemoteJWKSet(new URL('/keys', fixture.issuer));
      await native.register(rateLimit, fixtureLimit('http2'));
      guardFixture(native);
      native.decorateRequest('ownedContext', null);
      native.addHook('preValidation', async (request, reply) => {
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
          assert.ok(scopes.includes('graphql:read'));
          request.ownedContext = { auth: { tenantId: payload.tenant_id }, identity: { scopes } };
        } catch {
          return reply.code(401).send({ errors: [{ message: 'Authentication required' }] });
        }
      });
      native.addHook('preSerialization', async (_request, _reply, payload) => {
        assert.ok(Buffer.byteLength(JSON.stringify(payload)) <= 4096);
        return payload;
      });
      await native.register(mercurius, {
        schema,
        resolvers,
        // Parser errors precede authentication; an empty error context grants no resolver authority.
        context: (request) => request.ownedContext ?? {},
        graphiql: false,
        jit: 0,
        queryDepth: 3,
      });
      observe(native);
      origin = await native.listen({ host: '127.0.0.1', port: 0 });
    } else {
      app = await createApplication({
        service: { name: 'graphql-h2', version: '1.0.0', environment: 'test' },
        http: {
          protocol: 'https',
          http2: true,
          host: '127.0.0.1',
          port: 0,
          tls: {
            privateKeyFile: fixture.privateKeyFile,
            certificateFile: fixture.certificateFile,
            minVersion: 'TLSv1.3',
          },
        },
        security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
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
                  ...(exporter ? { exporter } : {}),
                }),
              ]
            : []),
          apiPlugin({
            bodyLimitBytes: 4096,
            dependencies: ['security', ...(enabled ? ['telemetry', 'metering'] : [])],
          }),
          fixtureAdmission(COMPONENTS.api, 'http2'),
          graphqlPlugin({
            schema,
            resolvers,
            security: {
              auth: { required: true, scopes: ['graphql:read'] },
              authorizeField: ({ context, field }) =>
                field.fieldName !== 'privateNote' &&
                !!context.auth &&
                context.identity.scopes.includes('graphql:read'),
              limits: {
                maxDepth: 3,
                maxDocumentBytes: 4096,
                maxVariablesBytes: 1024,
                maxResultBytes: 4096,
                maxComplexity: 1000,
              },
            },
          }),
          {
            id: 'graphql-h2-observation',
            version: '1.0.0',
            capabilities: new Set(),
            dependencies: ['api', 'graphql'],
            init(context) {
              observe(context.require(COMPONENTS.api).native());
            },
            close() {},
          },
        ],
      });
      await app.start();
      native = app.resolve(COMPONENTS.api).native();
      origin = app.resolve(COMPONENTS.api).address();
    }
    return {
      origin,
      stats: () => ({
        callbacks,
        tenantCallbacks: [...tenantCallbacks],
        logFailure,
        wire: wire.snapshot(),
      }),
      async drainWire() {
        await wire.waitForSessionRetirement();
        await setImmediate();
        await setImmediate();
      },
      async resetWire() {
        await wire.waitForSessionRetirement();
        await setImmediate();
        await setImmediate();
        wire.reset();
      },
      async complete() {
        if (!enabled) return { telemetry: null, meter: null, usage: null, logFailure };
        await app.meter.flush();
        await app.telemetry.flush();
        const usage = await captureGraphqlH2Usage(
          options.directory,
          graphqlH2PrivateValues(fixture),
        );
        assert.equal(app.meter.snapshot().activeSessions, 0);
        assert.equal(
          usage.rows,
          app.meter.stats().exported,
          'Usage retention must contain every acknowledged row',
        );
        return { telemetry: app.telemetry.stats(), meter: app.meter.stats(), usage, logFailure };
      },
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}

export async function graphqlH2Cycle(server, fixture, transport, tenantIndex = 0) {
  const response = await graphqlH2Request(server.origin, fixture, transport, {
    token: fixture.tokens[tenantIndex],
  });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, { data: { ping: 'pong-' + tenantIndex } });
  assert.equal(response.httpVersion, transport === 'http2' ? '2.0' : '1.1');
  return response;
}

/** Both negotiated protocols and real denials exercise exactly the same live listener. */
export async function verifyGraphqlH2(server, fixture) {
  for (const transport of ['http2', 'http1-fallback']) {
    for (const tenant of [0, 1]) await graphqlH2Cycle(server, fixture, transport, tenant);
    const before = server.stats().callbacks;
    for (const token of [fixture.invalidToken, fixture.foreignToken, fixture.unscopedToken]) {
      const response = await graphqlH2Request(server.origin, fixture, transport, { token });
      assert.ok([401, 403].includes(response.status));
    }
    const privateField = await graphqlH2Request(server.origin, fixture, transport, {
      query: '{ privateNote }',
    });
    assert.ok(privateField.body.errors?.length);
    const deep = await graphqlH2Request(server.origin, fixture, transport, {
      query: '{ branch { next { next { next { leaf } } } } }',
    });
    assert.ok(deep.body.errors?.length);
    const oversized = await graphqlH2Request(server.origin, fixture, transport, {
      query: ' '.repeat(5000) + '{ ping }',
    });
    assert.equal(oversized.status, 413);
    assert.equal(server.stats().callbacks, before);
    await assert.rejects(graphqlH2Request(server.origin, fixture, transport, { wrongName: true }), {
      code: 'ERR_TLS_CERT_ALTNAME_INVALID',
    });
    await assert.rejects(
      graphqlH2Request(server.origin, fixture, transport, { untrusted: true }),
      (error) =>
        [
          'DEPTH_ZERO_SELF_SIGNED_CERT',
          'SELF_SIGNED_CERT_IN_CHAIN',
          'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
        ].includes(error.code),
    );
    assert.equal(server.stats().callbacks, before);
    await graphqlH2Cycle(server, fixture, transport);
  }
  const wire = server.stats().wire;
  assert.ok(wire.http2Requests > 0 && wire.http11Requests > 0);
  assert.equal(wire.observerFailures, 0);
  return {
    sameSecureListener: true,
    responseHttpVersions: ['2.0', '1.1'],
    authorizedTls13: true,
    wrongNameAndCaRejectedBeforeEffects: true,
    signedTwoTenantAdmission: true,
    scopeAndTenantAndSignatureDenials: true,
    depthAndPrivateFieldAndBodyDenials: true,
  };
}

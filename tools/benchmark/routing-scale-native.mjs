// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { fixtureLimit, guardFixture } from './fixture-admission.mjs';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { capabilitiesPath } from './routing-workload.mjs';
import { routingScaleCorpus } from './routing-scale-corpus.mjs';

/** Explicit stock Map over trusted fixture data, not the framework validator or dispatcher. */
export async function nativeRoutingScale(fixture, size) {
  const corpus = routingScaleCorpus(fixture, size),
    operation = corpus.operation,
    table = new Map(
      corpus.registry.bindings.map((binding) => [
        JSON.stringify([binding.tenantId, binding.operationId]),
        binding,
      ]),
    ),
    keys = createRemoteJWKSet(new URL('/keys', fixture.issuer)),
    identities = new WeakMap();
  assert.equal(table.size, size);
  const binding = (tenant) => table.get(JSON.stringify([tenant.tenantId, operation.id])),
    permitted = (tenant) =>
      operation.policy.requiredScopes.every((scope) => tenant.scopes.includes(scope)),
    fail = (reply, status, error) => reply.code(status).send({ error });
  const server = Fastify({
    logger: false,
    bodyLimit: operation.maxBodyBytes,
    https: {
      key: await readFile(fixture.privateKeyFile),
      cert: await readFile(fixture.certificateFile),
    },
  });
  await server.register(rateLimit, fixtureLimit('routing'));
  guardFixture(server);
  server.addHook('preValidation', async (incoming, reply) => {
    try {
      const bearer = incoming.headers.authorization;
      assert.ok(typeof bearer === 'string' && /^Bearer [^\s]+$/.test(bearer));
      const { payload } = await jwtVerify(bearer.slice(7), keys, {
        issuer: fixture.issuer,
        audience: fixture.audience,
        algorithms: ['RS256'],
        requiredClaims: ['sub', 'exp', 'tenant_id'],
      });
      assert.ok(
        corpus.tenants.has(payload.tenant_id) ||
          [fixture.otherTenant, fixture.emptyTenant].includes(payload.tenant_id),
      );
      identities.set(incoming, {
        tenantId: payload.tenant_id,
        scopes: typeof payload.scope === 'string' ? payload.scope.split(' ') : [],
      });
    } catch {
      return fail(reply, 401, 'EK_AUTH_REQUIRED');
    }
  });
  server.setErrorHandler((error, _incoming, reply) =>
    fail(
      reply,
      error.validation ? 400 : 500,
      error.validation ? 'EK_TROUTE_CONTRACT' : 'EK_TROUTE_UPSTREAM',
    ),
  );
  try {
    server.post(
      operation.path,
      { schema: { ...operation.schemas, response: { 200: operation.schemas.response } } },
      (incoming, reply) => {
        const identity = identities.get(incoming);
        if (!binding(identity)) return fail(reply, 404, 'EK_TROUTE_UNMAPPED');
        if (!permitted(identity)) return fail(reply, 403, 'EK_TROUTE_FORBIDDEN');
        return corpus.handlers.calculate({
          auth: identity,
          params: incoming.params,
          body: incoming.body,
        });
      },
    );
    server.get(capabilitiesPath, (incoming, reply) => {
      reply.header('cache-control', 'private, no-store').header('vary', 'Authorization');
      if (Object.keys(incoming.query).length) return fail(reply, 400, 'EK_TCAP_UNAVAILABLE');
      const identity = identities.get(incoming);
      return {
        schemaVersion: '1.0.0',
        revision: corpus.registry.revision,
        activationGeneration: corpus.registry.activationGeneration,
        capabilities:
          binding(identity) && permitted(identity)
            ? [
                {
                  operationId: operation.id,
                  method: operation.method,
                  path: operation.path,
                  label: operation.label,
                },
              ]
            : [],
      };
    });
    const address = await server.listen({ host: '127.0.0.1', port: 0 });
    return {
      api: { address: () => address },
      registry: corpus.registry,
      size,
      stats: corpus.stats,
      providerLoadCount: () => 0,
      nativeMapBuildCount: 1,
      close: () => server.close(),
    };
  } catch (error) {
    await server.close();
    throw error;
  }
}

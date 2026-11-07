// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

/** Prepare trusted valid data using stock Fastify/JOSE; no emulated invalid-registry policy. */
export async function prepareStartupNative(corpus, fixture, libraries) {
  const { Fastify, createRemoteJWKSet, jwtVerify, readFile } = libraries;
  const operation = corpus.operation,
    bindings = new Map(
      corpus.registry.bindings.map((row) => [JSON.stringify([row.tenantId, row.operationId]), row]),
    ),
    keys = createRemoteJWKSet(new URL('/keys', fixture.issuer)),
    identities = new WeakMap();
  assert.equal(bindings.size, corpus.registry.bindings.length);
  const server = Fastify({
    logger: false,
    bodyLimit: operation.maxBodyBytes,
    https: {
      key: await readFile(fixture.privateKeyFile),
      cert: await readFile(fixture.certificateFile),
    },
  });
  const fail = (reply, status, error) => reply.code(status).send({ error });
  server.addHook('preValidation', async (request, reply) => {
    try {
      const bearer = request.headers.authorization;
      assert.ok(typeof bearer === 'string' && /^Bearer [^\s]+$/.test(bearer));
      const { payload } = await jwtVerify(bearer.slice(7), keys, {
        issuer: fixture.issuer,
        audience: fixture.audience,
        algorithms: ['RS256'],
        requiredClaims: ['sub', 'exp', 'tenant_id'],
      });
      assert.ok(corpus.tenants.has(payload.tenant_id));
      identities.set(request, {
        tenantId: payload.tenant_id,
        scopes: typeof payload.scope === 'string' ? payload.scope.split(' ') : [],
      });
    } catch {
      return fail(reply, 401, 'EK_AUTH_REQUIRED');
    }
  });
  server.setErrorHandler((error, _request, reply) =>
    fail(
      reply,
      error.validation ? 400 : 500,
      error.validation ? 'EK_TROUTE_CONTRACT' : 'EK_TROUTE_UPSTREAM',
    ),
  );
  server.post(
    operation.path,
    { schema: { ...operation.schemas, response: { 200: operation.schemas.response } } },
    (request, reply) => {
      const identity = identities.get(request);
      if (!bindings.has(JSON.stringify([identity.tenantId, operation.id])))
        return fail(reply, 404, 'EK_TROUTE_UNMAPPED');
      if (!operation.policy.requiredScopes.every((scope) => identity.scopes.includes(scope)))
        return fail(reply, 403, 'EK_TROUTE_FORBIDDEN');
      return corpus.handlers.calculate({
        auth: identity,
        params: request.params,
        body: request.body,
      });
    },
  );
  let address,
    phase = 'CREATED';
  return {
    api: { address: () => address },
    start: async () => {
      address = await server.listen({ host: '127.0.0.1', port: 0 });
      phase = 'READY';
    },
    stop: async () => {
      await server.close();
      address = undefined;
      phase = 'CLOSED';
    },
    state: () => phase,
    providerLoads: () => 0,
    nativeBindingMapBuildCount: 1,
  };
}

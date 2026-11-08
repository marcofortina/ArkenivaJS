// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { types } from 'node:util';
import { Writable } from 'node:stream';
import { createApplication, COMPONENTS, KitError } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { loggingPlugin } from '@arkenivajs/logging';
import { securityPlugin } from '@arkenivajs/security';
import { tenantRoutingPlugin, TENANT_ROUTING_CAPABILITY } from '@arkenivajs/tenant-routing';
import { routingScaleCorpus, routingScalePrivateValues } from './routing-scale-corpus.mjs';
import { assertRoutingPrivacy } from './routing-sustained-fixture.mjs';

/** Compare metadata lookup only, sharing one real application authentication authority. */
export async function createRoutingLookupFixture(fixture, size) {
  const corpus = routingScaleCorpus(fixture, size),
    privateValues = routingScalePrivateValues(fixture),
    allowed = new Set([...corpus.tenants.keys(), fixture.emptyTenant]);
  let loads = 0,
    closed = false,
    privacyViolations = 0,
    tail = '',
    app;
  const sink = new Writable({
    write(chunk, _encoding, done) {
      try {
        assert.ok(chunk.length <= 65536);
        const text = tail + chunk.toString('utf8');
        assertRoutingPrivacy(text, privateValues);
        tail = text.slice(-Math.max(...privateValues.map((value) => value.length)));
      } catch {
        privacyViolations++;
      }
      done();
    },
  });
  try {
    app = await createApplication({
      service: { name: 'routing-lookup-comparison', version: '1.0.0', environment: 'test' },
      http: {
        host: '127.0.0.1',
        port: 0,
        protocol: 'https',
        tls: { privateKeyFile: fixture.privateKeyFile, certificateFile: fixture.certificateFile },
      },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      plugins: [
        loggingPlugin({ destination: sink }),
        securityPlugin({
          allowInsecureLoopback: true,
          jwksUrl: fixture.issuer + '/keys',
          authorizeTenant: (_identity, tenant) => allowed.has(tenant),
        }),
        apiPlugin({ dependencies: ['security'] }),
        tenantRoutingPlugin({
          registry: {
            async loadSnapshot() {
              loads++;
              return corpus.registry;
            },
          },
          handlers: corpus.handlers,
          authorize: () => true,
          activation: 'startup',
          maxCapabilities: 1,
        }),
      ],
    });
    await app.start();
    const auth = app.resolve(COMPONENTS.auth),
      routing = app.resolve(TENANT_ROUTING_CAPABILITY),
      implementations = new Map(corpus.registry.implementations.map((value) => [value.id, value])),
      rows = new Map();
    // Stock fixture data indexing excludes startup validation and business authorization.
    for (const binding of corpus.registry.bindings) {
      const implementation = implementations.get(binding.implementationId);
      assert.ok(implementation && binding.enabled);
      rows.set(binding.tenantId + '\0' + binding.operationId, {
        operationId: binding.operationId,
        implementationId: implementation.id,
        revision: corpus.registry.revision,
        activationGeneration: corpus.registry.activationGeneration,
        kind: implementation.kind,
      });
    }
    assert.equal(rows.size, size);
    const failure = (code) => new KitError({ code, message: 'Routing lookup is unavailable' });
    const native = (operationId, tenant) => {
      if (closed) throw failure('EK_RESOURCE_CLOSED');
      if (app.state !== 'READY') throw failure('EK_LIFECYCLE_STATE');
      try {
        if (!tenant || typeof tenant !== 'object' || types.isProxy(tenant))
          throw failure('EK_AUTH_REQUIRED');
        const identity = Object.getOwnPropertyDescriptor(tenant, 'identity');
        if (!identity || !('value' in identity) || auth.tenantFrom(identity.value) !== tenant)
          throw failure('EK_AUTH_REQUIRED');
      } catch {
        throw failure('EK_AUTH_REQUIRED');
      }
      if (typeof operationId !== 'string') return null;
      const row = rows.get(tenant.tenantId + '\0' + operationId);
      return row ? Object.freeze({ ...row }) : null;
    };
    return Object.freeze({
      lookups: Object.freeze({
        BASELINE: native,
        FRAMEWORK: (operationId, tenant) => routing.api.resolve(operationId, tenant),
      }),
      async tenant(token) {
        return auth.tenantFrom(await auth.verifyBearer('Bearer ' + token));
      },
      revoke(tenant) {
        allowed.delete(tenant.tenantId);
      },
      operationId: corpus.operation.id,
      metadata: Object.freeze({
        bindingCount: size,
        tenantCount: corpus.tenants.size,
        jsonBytes: Buffer.byteLength(JSON.stringify(corpus.registry)),
        operationCount: corpus.registry.operations.length,
        implementationCount: corpus.registry.implementations.length,
        revision: corpus.registry.revision,
        activationGeneration: corpus.registry.activationGeneration,
      }),
      observations: () => ({
        providerLoads: loads,
        nativeIndexEntries: rows.size,
        handlerCalls: Object.values(corpus.stats()).reduce((sum, value) => sum + value, 0),
        privacyViolations,
      }),
      async close() {
        closed = true;
        try {
          await app.stop();
          assert.equal(app.state, 'CLOSED');
          assert.equal(privacyViolations, 0, 'Private input reached the lookup log sink');
        } finally {
          sink.destroy();
        }
      },
    });
  } catch (error) {
    try {
      await app?.stop();
    } finally {
      sink.destroy();
    }
    throw error;
  }
}

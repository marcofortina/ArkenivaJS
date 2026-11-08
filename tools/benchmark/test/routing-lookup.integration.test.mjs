// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { stat } from 'node:fs/promises';
import { createRoutingLookupFixture } from '../routing-lookup-fixture.mjs';
import { startRoutingSustainedFixture } from '../routing-sustained-fixture.mjs';

for (const size of [1, 100, 10000])
  test(
    `Native and public ${size}-binding lookups require live signed tenant authority`,
    { timeout: 30000 },
    async () => {
      const authority = await startRoutingSustainedFixture();
      let lookup;
      try {
        lookup = await createRoutingLookupFixture(authority.fixture, size);
        const first = await lookup.tenant(authority.fixture.token),
          last = size === 1 ? first : await lookup.tenant(authority.fixture.otherToken),
          empty = await lookup.tenant(authority.fixture.emptyToken);
        assert.equal(lookup.metadata.bindingCount, size);
        assert.equal(lookup.metadata.tenantCount, size);
        for (const tenant of [first, last]) {
          const expected = lookup.lookups.FRAMEWORK(lookup.operationId, tenant),
            observed = lookup.lookups.BASELINE(lookup.operationId, tenant);
          assert.ok(expected);
          assert.deepEqual(observed, expected);
          assert.ok(Object.isFrozen(observed) && Object.isFrozen(expected));
          for (const resolve of Object.values(lookup.lookups)) {
            assert.notEqual(
              resolve(lookup.operationId, tenant),
              resolve(lookup.operationId, tenant),
            );
            assert.equal(resolve('unregistered.operation', tenant), null);
            assert.equal(resolve(lookup.operationId, empty), null);
          }
        }
        let effects = 0;
        const fail = () => {
          effects++;
          throw new Error('Untrusted tenant inspection must not execute');
        };
        for (const resolve of Object.values(lookup.lookups))
          for (const operation of [null, {}, Symbol('unknown'), new Proxy({}, { get: fail })])
            assert.equal(resolve(operation, first), null);
        for (const resolve of Object.values(lookup.lookups))
          for (const tenant of [
            null,
            {},
            { ...first },
            { ...first, identity: { ...first.identity } },
            Object.defineProperty({}, 'identity', { enumerable: true, get: fail }),
            new Proxy(first, { get: fail, getOwnPropertyDescriptor: fail, getPrototypeOf: fail }),
          ])
            assert.throws(() => resolve(lookup.operationId, tenant), { code: 'EK_AUTH_REQUIRED' });
        assert.equal(effects, 0);
        await assert.rejects(lookup.tenant(authority.fixture.invalidToken));
        await assert.rejects(lookup.tenant(authority.fixture.foreignToken));
        lookup.revoke(first);
        for (const resolve of Object.values(lookup.lookups))
          assert.throws(() => resolve(lookup.operationId, first), { code: 'EK_AUTH_REQUIRED' });
        assert.deepEqual(lookup.observations(), {
          providerLoads: 1,
          nativeIndexEntries: size,
          handlerCalls: 0,
          privacyViolations: 0,
        });
        await lookup.close();
        for (const resolve of Object.values(lookup.lookups))
          assert.throws(() => resolve(lookup.operationId, empty), { code: 'EK_RESOURCE_CLOSED' });
      } finally {
        await lookup?.close();
        await authority.close();
      }
      await assert.rejects(stat(authority.fixture.privateKeyFile), { code: 'ENOENT' });
      await assert.rejects(stat(authority.fixture.certificateFile), { code: 'ENOENT' });
    },
  );

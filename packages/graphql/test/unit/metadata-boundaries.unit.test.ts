// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildSchema, execute, parse } from 'graphql';
import { COMPONENTS } from '@arkenivajs/core';
import type { AuthService } from '@arkenivajs/core';
import { capture } from '../../dist/policy.js';
import { Operation } from '../../dist/operation.js';
import { authorizeMetadata, bindMetadata, installMetadata } from '../../dist/metadata.js';
import { fixture } from '../fixture.js';

test(
  'Retired native introspection bindings cannot retain authority from a genuinely verified administrator',
  { timeout: 10000 },
  async () => {
    const f = await fixture(),
      authority = f.app.resolve<AuthService>(COMPONENTS.auth);
    let scope: Operation | undefined, retire: (() => void) | undefined;
    try {
      const identity = await authority.verifyBearer(await f.token('tenant-a', 'graphql:admin')),
        auth = authority.tenantFrom(identity);
      let authorized = 0;
      const settings = capture({
        schema: 'type Query { ping: String }',
        resolvers: {},
        security: {
          introspection: 'authenticated',
          introspectionScope: 'graphql:admin',
          authorizeField: ({ context }) => {
            assert.equal(context.identity, identity);
            assert.equal(context.auth, auth);
            return true;
          },
        },
      });
      scope = new Operation(
        { requestId: 'owned-native-admin', identity, auth },
        settings.security.limits,
        new AbortController().signal,
      );
      const owner = scope,
        schema = buildSchema(settings.schema),
        document = parse('{ __schema { queryType { name } } }'),
        context = {};
      installMetadata();
      retire = bindMetadata(context, () => ({
        scope: owner,
        settings,
        authorizeIntrospection() {
          owner.check();
          assert.ok(identity.scopes.includes('graphql:admin'));
          authorized++;
        },
      }));
      const nativeCopy = { ...context };
      authorizeMetadata(nativeCopy);
      const live = await execute({ schema, document, contextValue: nativeCopy });
      assert.equal(live.errors, undefined);
      assert.deepEqual(JSON.parse(JSON.stringify(live)), {
        data: { __schema: { queryType: { name: 'Query' } } },
      });
      assert.ok(authorized > 1);
      const before = authorized;
      retire();
      assert.throws(() => authorizeMetadata(nativeCopy), { code: 'EK_GQL_FORBIDDEN' });
      // Even actual authority-issued identity objects do not create an owned execution binding.
      assert.throws(() => authorizeMetadata({ identity, auth }), { code: 'EK_GQL_FORBIDDEN' });
      const retired = await execute({ schema, document, contextValue: nativeCopy });
      assert.equal(retired.data, null);
      assert.equal(retired.errors?.length, 1);
      assert.equal(authorized, before);
      const unrelated = await execute({ schema, document, contextValue: {} });
      assert.equal(unrelated.errors, undefined);
    } finally {
      retire?.();
      scope?.end();
      if (scope) await scope.completion;
      await f.close();
    }
  },
);

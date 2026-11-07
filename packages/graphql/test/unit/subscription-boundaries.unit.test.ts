// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parse, subscribe } from 'graphql';
import type { ExecutionResult } from 'graphql';
import { COMPONENTS, KitError } from '@arkenivajs/core';
import type { AuthService } from '@arkenivajs/core';
import type { GraphqlSubscriptionSource } from '../../dist/index.js';
import { capture } from '../../dist/policy.js';
import { compileSchema } from '../../dist/schema.js';
import { OwnedContexts } from '../../dist/contexts.js';
import { Operation } from '../../dist/operation.js';
import { protectFields } from '../../dist/fields.js';
import { installMetadata } from '../../dist/metadata.js';
import { SubscriptionExecution } from '../../dist/subscription-execution.js';
import { fixture } from '../fixture.js';

const hasCode = (code: string) => (error: unknown) =>
  error instanceof KitError && error.code === code;

/** Use the real signing fixture and authority for every native execution boundary. */
async function scenario(
  source: GraphqlSubscriptionSource,
  owner = new AbortController(),
  observed?: ConstructorParameters<typeof SubscriptionExecution>[8],
) {
  const f = await fixture();
  try {
    const authority = f.app.resolve<AuthService>(COMPONENTS.auth),
      token = await f.token(),
      identity = await authority.verifyBearer(token),
      principal = authority.tenantFrom(identity);
    let mappings = 0;
    const settings = capture({
        schema:
          'type Event { value: String! } type Query { ping: String } type Subscription { notice: Event! }',
        resolvers: {
          Subscription: {
            notice: {
              subscribe: source,
              resolve(parent) {
                mappings++;
                return parent;
              },
            },
          },
        },
        security: {
          auth: { required: true, scopes: ['graphql:read'] },
          authorizeField: () => true,
        },
      }),
      schema = compileSchema(settings),
      scopes = new OwnedContexts<Operation>(),
      executions = new OwnedContexts<SubscriptionExecution>();
    protectFields(schema, settings, scopes, executions);
    installMetadata();
    const execution = new SubscriptionExecution(
        settings,
        authority,
        token,
        principal,
        { requestId: 'owned-subscription-boundary' },
        owner.signal,
        undefined,
        undefined,
        observed,
      ),
      context = {};
    // A pre-aborted owner intentionally refuses all bindings.
    if (!owner.signal.aborted) execution.bind(context, scopes);
    const release = executions.bind(context, () => execution);
    return {
      execution,
      mappings: () => mappings,
      async start() {
        await execution.prepare();
        const value = await subscribe({
          schema,
          document: parse('subscription { notice { value } }'),
          contextValue: { ...context },
        });
        assert.ok(Symbol.asyncIterator in value, 'The native engine must establish an iterator');
        return value as AsyncIterableIterator<ExecutionResult>;
      },
      async close() {
        try {
          await execution.close();
        } finally {
          release();
          await f.close();
        }
      },
    };
  } catch (error) {
    await f.close();
    throw error;
  }
}

test('Pre-aborted and unopened subscription owners cannot acquire application sources', async () => {
  let allocations = 0;
  const source: GraphqlSubscriptionSource = async function* () {
    allocations++;
    yield { value: 'forbidden' };
  };
  const owner = new AbortController();
  owner.abort();
  const aborted = await scenario(source, owner),
    unopened = await scenario(source);
  try {
    await assert.rejects(aborted.execution.prepare(), hasCode('EK_GQL_SUBSCRIPTION'));
    assert.throws(
      () => aborted.execution.bind({}, new OwnedContexts<Operation>()),
      hasCode('EK_GQL_SUBSCRIPTION'),
    );
    assert.deepEqual(await aborted.execution.next(), { done: true, value: undefined });
    await assert.rejects(unopened.execution.next(), hasCode('EK_GQL_SUBSCRIPTION'));
    await unopened.execution.completion;
    assert.equal(aborted.execution.hasFailure(), false);
    assert.equal(aborted.execution.retirementFailed(), false);
    assert.equal(allocations, 0);
  } finally {
    await Promise.all([aborted.close(), unopened.close()]);
  }
});

test('Cancellation after fresh authority checks cannot publish a prepared subscription scope', async () => {
  let allocations = 0;
  const owner = new AbortController(),
    r = await scenario(
      async function* () {
        allocations++;
        yield { value: 'forbidden' };
      },
      owner,
      async () => {
        // Resolve the authority step first, then cancel before its caller publishes the scope.
        queueMicrotask(() => queueMicrotask(() => owner.abort()));
      },
    );
  try {
    await assert.rejects(r.execution.prepare(), hasCode('EK_GQL_TIMEOUT'));
    await r.execution.completion;
    assert.equal(r.execution.current, undefined);
    assert.equal(allocations, 0);
  } finally {
    await r.close();
  }
});

test('Cancellation after event authority checks discards the event before mappings and getters', async () => {
  let reads = 0,
    closes = 0;
  const owner = new AbortController(),
    r = await scenario(
      async function* () {
        try {
          yield {
            get value() {
              reads++;
              return 'forbidden';
            },
          };
        } finally {
          closes++;
        }
      },
      owner,
      async (_scope, phase) => {
        if (phase === 'event') queueMicrotask(() => queueMicrotask(() => owner.abort()));
      },
    );
  try {
    const values = await r.start();
    assert.deepEqual(await values.next(), { done: true, value: undefined });
    await r.execution.completion;
    assert.equal(reads, 0);
    assert.equal(r.mappings(), 0);
    assert.equal(closes, 1);
  } finally {
    await r.close();
  }
});

test('Overlapping execution reads are refused while the admitted event remains owned', async () => {
  let enter!: () => void, release!: () => void;
  const entered = new Promise<void>((resolve) => {
      enter = resolve;
    }),
    wait = new Promise<void>((resolve) => {
      release = resolve;
    }),
    r = await scenario(async function* () {
      enter();
      await wait;
      yield { value: 'admitted' };
    });
  try {
    const values = await r.start(),
      pending = values.next();
    await entered;
    await assert.rejects(r.execution.next(), hasCode('EK_GQL_BACKPRESSURE'));
    assert.equal(r.mappings(), 0);
    release();
    const result = await pending;
    assert.deepEqual(JSON.parse(JSON.stringify(result.value)), {
      data: { notice: { value: 'admitted' } },
    });
    assert.equal(r.mappings(), 1);
    await values.return?.();
    await r.execution.completion;
  } finally {
    release();
    await r.close();
  }
});

test('Source and retirement failures remain visible after execution completion', async () => {
  let closes = 0;
  const r = await scenario(() => ({
    [Symbol.asyncIterator]() {
      return {
        async next(): Promise<IteratorResult<unknown>> {
          throw new Error('The owned source read failed');
        },
        async return(): Promise<IteratorResult<unknown>> {
          closes++;
          throw new Error('The owned source retirement failed');
        },
      };
    },
  }));
  try {
    const values = await r.start();
    await assert.rejects(values.next(), hasCode('EK_GQL_SUBSCRIPTION'));
    await r.execution.completion;
    assert.equal(r.execution.hasFailure(), true);
    assert.equal(r.execution.retirementFailed(), true);
    assert.equal(closes, 1);
    assert.equal(r.mappings(), 0);
  } finally {
    await r.close();
  }
});

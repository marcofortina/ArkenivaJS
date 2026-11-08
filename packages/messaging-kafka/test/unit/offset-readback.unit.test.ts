// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { requireCommittedOffset } from '../fixtures/offset-readback.js';

test('Matching durable offsets perform no additional broker read', async () => {
  await requireCommittedOffset('10', '10', [], async () => {
    assert.fail('A successful read must not change the native test sequence');
  });
});

test('A later correct offset diagnoses but never repairs the first failed read', async () => {
  let nextTurnReached = false,
    reads = 0;
  setImmediate(() => {
    nextTurnReached = true;
  });
  await assert.rejects(
    requireCommittedOffset(
      '8',
      '10',
      [
        {
          partition: 0,
          messageOffsetBefore: '9',
          requestedOffset: '10',
          messageOffsetAfter: '9',
          promiseFulfilled: true,
        },
      ],
      async () => {
        assert.equal(nextTurnReached, true);
        reads++;
        return '10';
      },
    ),
    (error: unknown) => {
      assert.ok(error instanceof assert.AssertionError);
      assert.equal(error.actual, '8');
      assert.equal(error.expected, '10');
      assert.match(error.message, /"afterEventLoopTurn":"10"/);
      assert.match(error.message, /"requestedOffset":"10"/);
      return true;
    },
  );
  assert.equal(reads, 1);
});

test('Diagnostic provider errors cannot replace the original assertion or expose their contents', async () => {
  const marker = 'owned-provider-error-content';
  await assert.rejects(
    requireCommittedOffset('8', '10', [], async () => {
      throw new Error(marker);
    }),
    (error: unknown) => {
      assert.ok(error instanceof assert.AssertionError);
      assert.equal(error.actual, '8');
      assert.equal(error.expected, '10');
      assert.match(error.message, /"diagnosticReadFailed":true/);
      assert.equal(error.message.includes(marker), false);
      assert.equal(error.cause, undefined);
      return true;
    },
  );
});

test('An absent initial committed offset remains a failure after a later successful read', async () => {
  await assert.rejects(
    requireCommittedOffset(undefined, '10', [], async () => '10'),
    (error: unknown) => {
      assert.ok(error instanceof assert.AssertionError);
      assert.equal(error.actual, undefined);
      assert.equal(error.expected, '10');
      return true;
    },
  );
});

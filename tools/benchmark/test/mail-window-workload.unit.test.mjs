// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mailReceiptAccumulator } from '../mail-receipt-accumulator.mjs';
import { mailWindowWorkload } from '../mail-window-workload.mjs';
import {
  attachmentBytes,
  mailPrivateValues,
  mailReceiptDigest,
  verifyMail,
  closeMailObservations,
} from '../mail-workload.mjs';

test('Bounded receipt hashes preserve ordered integrity and reject duplicates, malformed IDs and overflow', () => {
  for (const size of [0, 1, 19209, 2.5]) assert.throws(() => mailReceiptAccumulator(size));
  const ids = ['<first@unit.invalid>', '<second@unit.invalid>'],
    accumulator = mailReceiptAccumulator(2);
  for (const id of ['', 'injected\nreceipt', undefined, 'a'.repeat(2049)])
    assert.throws(() => accumulator.add(id));
  accumulator.add(ids[0]);
  assert.throws(() => accumulator.add(ids[0]));
  accumulator.add(ids[1]);
  assert.throws(() => accumulator.add('<overflow@unit.invalid>'));
  const result = accumulator.complete();
  assert.equal(result.totalReceipts, 2);
  assert.equal(result.receiptDigest, mailReceiptDigest(ids));
  assert.equal(result.retainedReceiptIds, 0);
  assert.equal(result.retainedReceiptHashBytesAfterCompletion, 0);
  assert.equal(result.receiptHashCapacity, 2);
  for (const id of ids) assert.equal(JSON.stringify(result).includes(id), false);
  assert.throws(() => accumulator.add('<closed@unit.invalid>'));
  assert.throws(() => accumulator.complete());
  accumulator.close();
});

test('Closing incomplete receipt observations prevents further additions and finalization', () => {
  const accumulator = mailReceiptAccumulator(2);
  accumulator.add('<unfinished@unit.invalid>');
  accumulator.close();
  accumulator.close();
  assert.throws(() => accumulator.add('<later@unit.invalid>'));
  assert.throws(() => accumulator.complete());
});

test('Checked SMTP accounting requires every fresh attachment result to be validated', async () => {
  let calls = 0;
  const ids = [],
    fixture = { checkedWindow: true, receiptsPerProfile: 5 };
  // This unit double checks result/stream accounting, never SMTP or performance.
  const service = {
    async verifyTransport() {
      return { available: true, checkedAt: new Date().toISOString() };
    },
    async send(message) {
      const chunks = [];
      for await (const chunk of message.attachments[0].content.stream) chunks.push(chunk);
      assert.deepEqual(Buffer.concat(chunks), attachmentBytes);
      const transportId = '<checked-' + ++calls + '@unit.invalid>';
      ids.push(transportId);
      return {
        outcome: 'accepted',
        accepted: [mailPrivateValues[2]],
        rejected: [],
        transportId,
        sentAt: new Date().toISOString(),
      };
    },
  };
  const operation = 'smtp-accepted-streamed-attachment';
  try {
    await verifyMail(service, fixture);
    const active = mailWindowWorkload(service, fixture, { maxCalls: 3 }),
      validate = active.validate(operation),
      elapsed = [];
    assert.throws(() => active.validate('unknown'));
    for (let i = 0; i < 3; i++) {
      const began = process.hrtime.bigint(),
        result = await active.workload[operation]();
      elapsed.push(Number(process.hrtime.bigint() - began) / 1e6);
      assert.throws(() => validate(false));
      validate(result);
    }
    await assert.rejects(active.workload[operation]());
    const result = await active.complete([
      {
        operation,
        sampleCount: 2,
        helperCalls: 2,
        warmupHelperCalls: 1,
        rawLatency: { unit: 'batch-milliseconds', values: elapsed.slice(1) },
      },
    ]);
    assert.equal(result.checkedSubmissionResults, 3);
    assert.equal(result.acceptedSubmissions, 3);
    assert.equal(result.totalReceipts, 5);
    assert.equal(result.receiptDigest, mailReceiptDigest(ids));
    assert.equal(result.expectedAttachmentBytes, 30);
    assert.equal(result.retainedReceiptIds, 0);
    assert.equal(result.retainedReceiptHashBytesAfterCompletion, 0);
    assert.equal(result.activeCallbacks, 0);
    await assert.rejects(active.complete([]));
    await assert.rejects(active.workload[operation]());
    closeMailObservations(service);
    await verifyMail(service, fixture);
    const unchecked = mailWindowWorkload(service, fixture);
    unchecked.validate(operation);
    await unchecked.workload[operation]();
    await unchecked.workload[operation]();
    await assert.rejects(unchecked.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
  } finally {
    closeMailObservations(service);
  }
});

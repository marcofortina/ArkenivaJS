// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

/** Retain bounded binary hashes, never the private SMTP receipt identifiers. */
export function mailReceiptAccumulator(maxReceipts) {
  assert.ok(Number.isSafeInteger(maxReceipts) && maxReceipts >= 2 && maxReceipts <= 19208);
  const hashes = Buffer.alloc(maxReceipts * 32),
    sequence = createHash('sha256').update('arkenivajs.mail.benchmark.receipts.v1\n');
  let count = 0,
    closed = false;
  return {
    add(id) {
      assert.equal(closed, false);
      assert.equal(typeof id, 'string');
      assert.ok(id.length > 0 && id.length <= 2048 && !/[\r\n]/.test(id));
      assert.ok(count < maxReceipts, 'The bounded SMTP receipt hash capacity is exceeded');
      const digest = createHash('sha256').update(id).digest();
      try {
        for (let index = 0; index < count; index++)
          assert.equal(
            hashes.subarray(index * 32, (index + 1) * 32).equals(digest),
            false,
            'A submitted SMTP receipt was repeated',
          );
        digest.copy(hashes, count * 32);
        sequence.update(JSON.stringify(id) + '\n');
        count++;
      } finally {
        digest.fill(0);
      }
    },
    complete() {
      assert.equal(closed, false);
      closed = true;
      const receiptDigest = sequence.digest('hex');
      hashes.fill(0);
      return {
        totalReceipts: count,
        receiptDigest,
        retainedReceiptIds: 0,
        retainedReceiptHashBytesAfterCompletion: 0,
        receiptHashCapacity: maxReceipts,
      };
    },
    close() {
      hashes.fill(0);
      if (!closed) sequence.destroy();
      closed = true;
    },
  };
}

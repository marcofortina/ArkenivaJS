// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import SftpClient from 'ssh2-sftp-client';
import { sftpWindowWorkload } from '../sftp-window-workload.mjs';
import {
  sftpCorpus,
  sftpSampleBytes,
  sftpSmallDownload,
  closeSftpObservations,
  summarizeSftpMeasurements,
} from '../sftp-workload.mjs';

const fixture = {
    root: '/home/transfer/data',
    fileStem: 'owned-comparison-' + 'a'.repeat(32),
    marker: 'unit-private-sftp-bytes',
    checkedWindow: true,
  },
  operation = 'download-validated-byte-stream';
function unitDownload({ corrupt = false, badReceipt = false } = {}) {
  const client = new SftpClient(),
    data = sftpCorpus(fixture, sftpSampleBytes);
  // This disconnected stream double checks byte/receipt/accounting guards, never SSH or performance.
  return {
    data,
    files: {
      native: () => client,
      async download(name, path, target) {
        assert.equal(name, 'owned');
        for (let offset = 0; offset < data.length; offset += 4096) {
          const chunk = Buffer.from(data.subarray(offset, offset + 4096));
          if (corrupt && offset === 0) chunk[0] ^= 1;
          await target(chunk);
        }
        return {
          remotePath: path,
          transferredBytes: data.length,
          sha256: badReceipt ? '0'.repeat(64) : createHash('sha256').update(data).digest('hex'),
        };
      },
    },
  };
}

test('Checked SFTP calls require exact byte results and validation before completion', async () => {
  const service = unitDownload();
  try {
    for (const maxCalls of [0, 4801, 1.5])
      assert.throws(() => sftpWindowWorkload(service, fixture, { maxCalls }));
    const active = sftpWindowWorkload(service, fixture, { maxCalls: 3 }),
      check = active.validate(operation);
    assert.throws(() => active.validate('unknown'));
    for (let index = 0; index < 3; index++) {
      const result = await active.workload[operation]();
      assert.equal(result, sftpSampleBytes);
      assert.throws(() => check(0));
      if (index < 2) check(result);
    }
    await assert.rejects(active.workload[operation]());
    await assert.rejects(active.complete([{ operation, helperCalls: 2, warmupHelperCalls: 1 }]));
  } finally {
    closeSftpObservations(service);
    service.data.fill(0);
  }
});

test('Corrupt delivered chunks and false download receipts fail before checked completion', async () => {
  for (const options of [{ corrupt: true }, { badReceipt: true }]) {
    const service = unitDownload(options);
    try {
      const active = sftpWindowWorkload(service, fixture);
      active.validate(operation);
      await assert.rejects(active.workload[operation]());
      await assert.rejects(active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
    } finally {
      closeSftpObservations(service);
      service.data.fill(0);
    }
  }
});

test('Checked stream summaries retain actual byte observations and exact warmup boundaries', async () => {
  const service = unitDownload(),
    values = [];
  try {
    for (let index = 0; index < 3; index++) values.push(await sftpSmallDownload(service, fixture));
    const record = {
        operation,
        helperCalls: 2,
        warmupHelperCalls: 1,
        sampleCount: 2,
        rawLatency: {
          unit: 'batch-milliseconds',
          values: values.slice(1).map((value) => value.elapsedMs),
        },
      },
      summary = summarizeSftpMeasurements(values, record, { checkedWindow: true });
    assert.equal(summary.actualCallbacks, 3);
    assert.equal(summary.warmupCallbacks, 1);
    assert.equal(summary.measuredCallbacks, 2);
    assert.equal(summary.downloadBytes, 3 * sftpSampleBytes);
    assert.equal(summary.destinationCallbacks, 48);
    assert.deepEqual(
      summary.measurements.map((value) => value.phase),
      ['warmup', 'measured', 'measured'],
    );
    for (const value of summary.measurements) {
      assert.equal(value.digestVerified, true);
      assert.equal(value.receiptVerified, true);
      assert.ok(value.firstByteMs >= 0 && value.firstByteMs <= value.elapsedMs);
    }
    assert.throws(() =>
      summarizeSftpMeasurements(values.slice(1), record, { checkedWindow: true }),
    );
    assert.throws(() =>
      summarizeSftpMeasurements(
        values,
        { ...record, warmupHelperCalls: 0 },
        { checkedWindow: true },
      ),
    );
  } finally {
    service.data.fill(0);
  }
});

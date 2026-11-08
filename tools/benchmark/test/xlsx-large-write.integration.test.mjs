// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import ExcelJS from 'exceljs';
import { KitError, createApplication } from '@arkenivajs/core';
import { dataXlsxPlugin, XLSX_CAPABILITY } from '@arkenivajs/data-xlsx';
import { waitForBenchmarkDeadline } from '../monotonic-deadline.mjs';

const rows = 16384,
  maximumArchiveBytes = 8 * 1024 ** 2,
  sheetName = 'Owned large output';
const values = (index) => [
  index,
  String(index).padStart(6, '0'),
  'owned-output-π-€',
  index % 2 === 0,
  index / 100,
  '=1+2',
];

/** The independent verifier uses a bounded native object model, without a streaming-memory claim. */
async function verifyNative(chunks, count, expectedSha256) {
  const native = new ExcelJS.Workbook();
  await native.xlsx.load(Buffer.concat(chunks));
  assert.equal(native.worksheets.length, 1);
  const sheet = native.getWorksheet(sheetName),
    digest = createHash('sha256');
  assert.ok(sheet);
  assert.equal(sheet.rowCount, count);
  for (let index = 1; index <= count; index++) {
    const row = sheet.getRow(index);
    assert.equal(row.cellCount, 6);
    const actual = Array.from({ length: 6 }, (_value, column) => row.getCell(column + 1).value);
    assert.deepEqual(actual, values(index));
    assert.equal(row.getCell(6).type, ExcelJS.ValueType.String);
    digest.update(JSON.stringify(actual) + '\n');
  }
  assert.equal(digest.digest('hex'), expectedSha256);
}

test(
  'A public 98304-cell XLSX writer awaits bounded output and recovers after an unknown sink outcome',
  { timeout: 90000, skip: process.env.ARKENIVA_XLSX_LARGE_WRITE_DISPOSABLE !== '1' },
  async (t) => {
    const app = await createApplication({
      service: { name: 'xlsx-large-write-functional', version: '1.0.0', environment: 'test' },
      plugins: [
        dataXlsxPlugin({
          defaults: { formulaPolicy: 'reject' },
          policy: {
            maxConcurrent: 1,
            timeoutMs: 10000,
            maxInputBytes: maximumArchiveBytes,
            maxOutputBytes: maximumArchiveBytes,
          },
        }),
      ],
    });
    let writer;
    try {
      await app.start();
      const service = app.resolve(XLSX_CAPABILITY),
        source = { traversals: 0, pulledRows: 0, retired: false },
        expected = createHash('sha256');
      writer = service.create();
      assert.throws(
        () => service.create(),
        (error) => error instanceof KitError && error.code === 'EK_XLSX_LIMIT',
      );
      await writer.addSheet(sheetName).addRows(
        (async function* () {
          source.traversals++;
          try {
            for (let index = 1; index <= rows; index++) {
              const cells = values(index);
              expected.update(JSON.stringify(cells) + '\n');
              source.pulledRows++;
              yield cells;
            }
          } finally {
            source.retired = true;
          }
        })(),
      );
      assert.deepEqual(source, { traversals: 1, pulledRows: rows, retired: true });
      const chunks = [];
      let bytes = 0,
        callbacks = 0,
        activeCallbacks = 0,
        maximumActiveCallbacks = 0,
        heldMs;
      const receipt = await writer.write(async (chunk) => {
        activeCallbacks++;
        maximumActiveCallbacks = Math.max(maximumActiveCallbacks, activeCallbacks);
        try {
          assert.equal(activeCallbacks, 1);
          assert.ok(chunk instanceof Uint8Array && chunk.length > 0);
          bytes += chunk.length;
          callbacks++;
          assert.ok(bytes <= maximumArchiveBytes && callbacks <= 1024);
          chunks.push(Buffer.from(chunk));
          if (callbacks === 1) {
            const began = performance.now();
            await waitForBenchmarkDeadline(began + 50);
            heldMs = performance.now() - began;
            assert.equal(callbacks, 1);
            assert.equal(activeCallbacks, 1);
            assert.ok(heldMs >= 50);
          }
          await setImmediate();
        } finally {
          activeCallbacks--;
        }
      });
      assert.deepEqual(receipt, { sheetCount: 1, writtenRows: rows, outputBytes: bytes });
      assert.equal(Object.isFrozen(receipt), true);
      assert.ok(callbacks > 1);
      assert.equal(activeCallbacks, 0);
      assert.equal(maximumActiveCallbacks, 1);
      await writer.close();
      writer = undefined;
      const contentSha256 = expected.digest('hex');
      await verifyNative(chunks, rows, contentSha256);
      chunks.length = 0;

      // A partial external write has an explicit unknown outcome and never a success receipt.
      writer = service.create();
      await writer.addSheet(sheetName).addRows([values(1)]);
      let failedSinkCalls = 0;
      await assert.rejects(
        writer.write(async () => {
          failedSinkCalls++;
          throw new Error('Owned sink failure marker');
        }),
        (error) =>
          error instanceof KitError &&
          error.code === 'EK_XLSX_FORMAT' &&
          error.details?.outcome === 'unknown' &&
          !JSON.stringify(error).includes('Owned sink failure marker'),
      );
      assert.equal(failedSinkCalls, 1);
      await writer.close();
      writer = service.create();
      await writer.addSheet(sheetName).addRows([values(1), values(2)]);
      const recovery = [],
        recoveryHash = createHash('sha256');
      for (const index of [1, 2]) recoveryHash.update(JSON.stringify(values(index)) + '\n');
      assert.equal(
        (
          await writer.write(async (chunk) => {
            recovery.push(Buffer.from(chunk));
          })
        ).writtenRows,
        2,
      );
      await writer.close();
      writer = undefined;
      assert.ok(recovery.reduce((sum, chunk) => sum + chunk.length, 0) <= maximumArchiveBytes);
      await verifyNative(recovery, 2, recoveryHash.digest('hex'));
      t.diagnostic(
        JSON.stringify({
          writtenRows: rows,
          checkedCells: rows * 6,
          archiveBytes: bytes,
          callbacks,
          maximumActiveCallbacks,
          heldMs,
          contentSha256,
          failedSinkCalls,
          recoveredSingleLane: true,
          releaseGate: false,
        }),
      );
    } finally {
      await writer?.close();
      await app.stop();
    }
  },
);

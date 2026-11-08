// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { Readable, Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import ExcelJS from 'exceljs';
import { createApplication } from '@arkenivajs/core';
import { dataXlsxPlugin, XLSX_CAPABILITY } from '@arkenivajs/data-xlsx';
import { waitForBenchmarkDeadline } from '../monotonic-deadline.mjs';

const sheet = 'Owned large worksheet';
const rowCount = 16384;
const maximumArchiveBytes = 8 * 1024 ** 2;
const values = (index) => [
  index,
  String(index).padStart(6, '0'),
  'owned-large-cell-π-€',
  index % 2 === 0,
  index / 100,
  'end',
];
const unwrapped = (cell) =>
  cell && typeof cell === 'object' && 'value' in cell ? cell.value : cell;

/** Native streaming fixture generation collects only the explicitly bounded compressed archive. */
async function fixture(count) {
  const chunks = [],
    hash = createHash('sha256');
  let bytes = 0;
  const sink = new Writable({
    write(chunk, _encoding, done) {
      bytes += chunk.length;
      if (bytes > maximumArchiveBytes)
        return done(new Error('The owned XLSX fixture exceeds its archive bound'));
      chunks.push(Buffer.from(chunk));
      done();
    },
  });
  const completed = finished(sink, { cleanup: true });
  void completed.catch(() => undefined);
  const book = new ExcelJS.stream.xlsx.WorkbookWriter({
    stream: sink,
    useStyles: false,
    useSharedStrings: false,
  });
  book.created = book.modified = new Date('2026-01-01T00:00:00.000Z');
  try {
    const worksheet = book.addWorksheet(sheet);
    for (let index = 1; index <= count; index++) {
      const cells = values(index);
      hash.update(JSON.stringify(cells) + '\n');
      worksheet.addRow(cells).commit();
    }
    worksheet.commit();
    await book.commit();
    await completed;
    return { archive: Buffer.concat(chunks), contentSha256: hash.digest('hex') };
  } catch (error) {
    sink.destroy();
    await completed.catch(() => undefined);
    throw error;
  }
}

async function holdOwnedRows(state) {
  let previous = -1,
    stable = 0;
  for (let attempt = 0; attempt < 100; attempt++) {
    await delay(10);
    assert.equal(state.retired, false);
    assert.ok(state.pulls < rowCount);
    stable = state.pulls === previous ? stable + 1 : 0;
    previous = state.pulls;
    if (stable < 3) continue;
    const before = state.pulls,
      began = performance.now();
    await waitForBenchmarkDeadline(began + 50);
    if (state.pulls !== before) {
      stable = 0;
      continue;
    }
    assert.equal(state.retired, false);
    return { before, after: state.pulls, observedHoldMs: performance.now() - began };
  }
  throw new Error('The owned XLSX row boundary did not reach a stable plateau');
}

test(
  'A 98304-cell public XLSX reader preserves ordered values and retires after an owned output pause',
  {
    timeout: 90000,
    skip: process.env.ARKENIVA_XLSX_LARGE_DISPOSABLE !== '1',
  },
  async (t) => {
    const large = await fixture(rowCount),
      small = await fixture(2);
    assert.ok(
      large.archive.length > small.archive.length && large.archive.length <= maximumArchiveBytes,
    );
    const originalSha = createHash('sha256').update(large.archive).digest('hex');
    const app = await createApplication({
      service: { name: 'xlsx-large-functional', version: '1.0.0', environment: 'test' },
      plugins: [
        dataXlsxPlugin({
          defaults: { formulaPolicy: 'reject', readMode: 'stream' },
          policy: {
            maxConcurrent: 1,
            timeoutMs: 10000,
            maxInputBytes: maximumArchiveBytes,
            maxOutputBytes: maximumArchiveBytes,
          },
        }),
      ],
    });
    let reader, output;
    try {
      await app.start();
      const service = app.resolve(XLSX_CAPABILITY),
        source = { bytes: 0, traversals: 0, retired: false },
        producer = { pulls: 0, retired: false },
        digest = createHash('sha256');
      const began = performance.now();
      reader = await service.open(
        (async function* () {
          source.traversals++;
          try {
            for (let offset = 0; offset < large.archive.length; offset += 4096) {
              const chunk = large.archive.subarray(offset, offset + 4096);
              source.bytes += chunk.length;
              yield chunk;
            }
          } finally {
            source.retired = true;
          }
        })(),
      );
      assert.deepEqual(reader.sheetNames, [sheet]);
      assert.equal(source.bytes, large.archive.length);
      assert.equal(source.traversals, 1);
      assert.equal(source.retired, true);
      let queueRows = 0,
        consumed = 0,
        firstRowMs,
        hold;
      output = Readable.from(
        (async function* () {
          try {
            for await (const row of reader.rows(sheet)) {
              producer.pulls++;
              yield row;
            }
          } finally {
            producer.retired = true;
          }
        })(),
        { objectMode: true, highWaterMark: 1 },
      );
      const sampleQueue = () => {
        queueRows = Math.max(queueRows, output.readableLength);
      };
      output.on('readable', sampleQueue);
      try {
        for await (const row of output) {
          firstRowMs ??= performance.now() - began;
          assert.equal(row.rowIndex, ++consumed);
          const cells = row.cells.map(unwrapped);
          assert.deepEqual(cells, values(consumed));
          digest.update(JSON.stringify(cells) + '\n');
          if (consumed === 256) hold = await holdOwnedRows(producer);
        }
      } finally {
        output.removeListener('readable', sampleQueue);
      }
      assert.equal(consumed, rowCount);
      assert.equal(producer.pulls, rowCount);
      assert.equal(producer.retired, true);
      assert.equal(digest.digest('hex'), large.contentSha256);
      assert.ok(queueRows <= 1);
      assert.equal(hold.before, hold.after);
      assert.ok(hold.observedHoldMs >= 50 && hold.before < rowCount);
      await reader.close();
      reader = undefined;
      assert.equal(createHash('sha256').update(large.archive).digest('hex'), originalSha);

      // Await the aborted reader's physical close before reusing the single workbook lane.
      const interrupted = await service.open(small.archive),
        controller = new AbortController();
      let interruptedRows = 0;
      await assert.rejects(
        async () => {
          try {
            for await (const row of interrupted.rows(sheet, { signal: controller.signal })) {
              assert.deepEqual(row.cells.map(unwrapped), values(++interruptedRows));
              controller.abort();
            }
          } finally {
            await interrupted.close();
          }
        },
        { code: 'EK_ABORTED' },
      );
      assert.equal(interruptedRows, 1);
      const healthy = await service.open(small.archive);
      let healthyRows = 0;
      try {
        for await (const row of healthy.rows(sheet))
          assert.deepEqual(row.cells.map(unwrapped), values(++healthyRows));
      } finally {
        await healthy.close();
      }
      assert.equal(healthyRows, 2);
      t.diagnostic(
        JSON.stringify({
          rows: consumed,
          cells: consumed * 6,
          compressedArchiveBytes: large.archive.length,
          firstRowMs,
          ownedOutputQueueRows: queueRows,
          producerPullsBeforeHold: hold.before,
          producerPullsAfterHold: hold.after,
          observedHoldMs: hold.observedHoldMs,
          completeContentVerified: true,
          sourceRetired: true,
          interruptedRows,
          healthyRows,
          opaqueCodecBufferBytes: null,
          exactPeakMemoryClaim: false,
          temporaryFilesWritten: 0,
          releaseGate: false,
        }),
      );
    } finally {
      try {
        if (output) {
          output.destroy();
          await finished(output, { cleanup: true }).catch(() => undefined);
        }
      } finally {
        try {
          await reader?.close();
        } finally {
          await app.stop();
        }
      }
    }
  },
);

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { KitError, createApplication } from '@arkenivajs/core';
import { documentsPdfPlugin, PDF_CAPABILITY } from '@arkenivajs/documents-pdf';

const pageCount = 100,
  linesPerPage = 16,
  maximumBytes = 8 * 1024 ** 2;
const line = (page, index) => `Owned PDF page ${page} line ${String(index).padStart(3, '0')}`;
const code = (expected) => (error) => error instanceof KitError && error.code === expected;

async function fixture() {
  const document = await PDFDocument.create(),
    font = await document.embedFont(StandardFonts.Helvetica);
  document.setTitle('Owned multipage title');
  document.setAuthor('Owned multipage author');
  document.setCreationDate(new Date('2026-01-01T00:00:00.000Z'));
  document.setModificationDate(new Date('2026-01-01T00:00:00.000Z'));
  for (let page = 1; page <= pageCount; page++) {
    const target = document.addPage([595, 842]);
    for (let index = 0; index < linesPerPage; index++)
      target.drawText(line(page, index), { x: 40, y: 740 - index * 36, font, size: 12 });
  }
  const bytes = new Uint8Array(await document.save({ useObjectStreams: false }));
  assert.ok(bytes.length > 16384 && bytes.length <= maximumBytes);
  return bytes;
}

async function children() {
  const raw = await readFile(`/proc/self/task/${process.pid}/children`, 'utf8');
  return raw.trim() ? raw.trim().split(/\s+/).map(Number) : [];
}

/** Wait only for physical ownership changes; never retry a failed application operation. */
async function waitForOwnership(predicate) {
  const deadline = performance.now() + 5000;
  do {
    const value = await predicate();
    if (value) return value;
    await delay(5);
  } while (performance.now() < deadline);
  throw new Error('The owned PDF native process did not change ownership before the deadline');
}

test(
  'A native 100-page PDF preserves ordered text, enforces limits and retires an aborted child',
  { timeout: 60000, skip: process.env.ARKENIVA_PDF_MULTIPAGE_DISPOSABLE !== '1' },
  async (t) => {
    assert.equal(process.platform, 'linux');
    assert.deepEqual(await children(), []);
    const source = await fixture(),
      inputSha256 = createHash('sha256').update(source).digest('hex'),
      app = await createApplication({
        service: { name: 'pdf-multipage-functional', version: '1.0.0', environment: 'test' },
        plugins: [
          documentsPdfPlugin({
            defaults: {},
            fontAllowlist: ['Helvetica'],
            policy: {
              maxConcurrent: 1,
              timeoutMs: 10000,
              maxInputBytes: maximumBytes,
              maxOutputBytes: maximumBytes,
            },
          }),
        ],
      });
    let pending, cancellation;
    try {
      await app.start();
      const pdf = app.resolve(PDF_CAPABILITY),
        info = await pdf.inspect(source);
      assert.deepEqual(info, {
        pages: pageCount,
        encrypted: false,
        signed: false,
        title: 'Owned multipage title',
        author: 'Owned multipage author',
      });
      const pages = await pdf.extractText(source),
        digest = createHash('sha256'),
        expected = createHash('sha256');
      assert.equal(pages.length, pageCount);
      assert.equal(Object.isFrozen(pages), true);
      let checkedLines = 0,
        checkedItems = 0;
      for (const [offset, page] of pages.entries()) {
        assert.equal(page.page, offset + 1);
        assert.equal(Object.isFrozen(page), true);
        assert.equal(Object.isFrozen(page.items), true);
        const actual = page.items.filter((item) => item.text.length > 0);
        assert.equal(actual.length, linesPerPage);
        for (const item of page.items) {
          assert.equal(Object.isFrozen(item), true);
          assert.ok([item.x, item.y, item.width, item.height].every(Number.isFinite));
          assert.ok(item.width >= 0 && item.height >= 0);
          checkedItems++;
        }
        for (const [index, item] of actual.entries()) {
          const text = line(offset + 1, index);
          assert.equal(item.text, text);
          assert.equal(item.x, 40);
          assert.equal(item.y, 740 - index * 36);
          assert.ok(item.width > 0 && item.height > 0);
          digest.update(JSON.stringify([page.page, item.text]) + '\n');
          expected.update(JSON.stringify([offset + 1, text]) + '\n');
          checkedLines++;
        }
      }
      assert.equal(checkedLines, pageCount * linesPerPage);
      const textSha256 = digest.digest('hex');
      assert.equal(textSha256, expected.digest('hex'));
      await assert.rejects(pdf.inspect(source, { maxPages: pageCount - 1 }), code('EK_PDF_LIMIT'));
      await assert.rejects(pdf.extractText(source, { maxTextItems: 10 }), code('EK_PDF_LIMIT'));

      // Abort only after the actual isolated child exists and the single lane rejects another call.
      assert.deepEqual(await children(), []);
      cancellation = new AbortController();
      pending = pdf.extractText(source, { signal: cancellation.signal });
      void pending.catch(() => undefined);
      const nativeChildren = await waitForOwnership(async () => {
        const current = await children();
        return current.length ? current : undefined;
      });
      assert.equal(nativeChildren.length, 1);
      await assert.rejects(pdf.inspect(source), code('EK_PDF_LIMIT'));
      cancellation.abort();
      await assert.rejects(pending, code('EK_ABORTED'));
      await waitForOwnership(async () => (await children()).length === 0);
      assert.equal((await pdf.inspect(source)).pages, pageCount);
      assert.equal(createHash('sha256').update(source).digest('hex'), inputSha256);
      t.diagnostic(
        JSON.stringify({
          pages: pageCount,
          checkedLines,
          checkedItems,
          inputBytes: source.length,
          inputSha256,
          textSha256,
          cancelledNativeChildren: nativeChildren.length,
          recoveredSingleLane: true,
          releaseGate: false,
        }),
      );
    } finally {
      cancellation?.abort();
      await pending?.catch(() => undefined);
      await app.stop();
      assert.deepEqual(await children(), []);
    }
  },
);

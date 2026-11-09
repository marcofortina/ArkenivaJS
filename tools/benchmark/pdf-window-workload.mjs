// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { PDFDocument } from 'pdf-lib';
import { nativePdf, pdfFixture } from './pdf-workload.mjs';
import { pdfInspectFixture, pdfInspectExpected, pdfInspectDescriptor } from './pdf-fixture.mjs';

export const pdfWindowOperations = Object.freeze(['inspect-fixed-one-page-pdf']);

/** Consume every actual inspection result without retaining private report strings. */
export function pdfWindowWorkload(service, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const input = pdfInspectFixture(),
    before = Buffer.from(input),
    digest = createHash('sha256');
  let selected = false,
    calls = 0,
    checked = 0,
    reportBytes = 0,
    completed = false;
  return {
    workload: {
      async 'inspect-fixed-one-page-pdf'() {
        assert.equal(completed, false);
        assert.equal(selected, true);
        assert.ok(calls < maxCalls, 'The selected PDF window capacity is exceeded');
        calls++;
        return service.inspect(input);
      },
    },
    validate(operation) {
      assert.equal(operation, pdfWindowOperations[0]);
      selected = true;
      return (value) => {
        assert.equal(completed, false);
        assert.ok(checked < calls);
        assert.deepEqual(value, pdfInspectExpected);
        const encoded = JSON.stringify(value),
          bytes = Buffer.byteLength(encoded);
        assert.ok(bytes > 0 && bytes <= 2048);
        digest.update(encoded);
        reportBytes += bytes;
        checked++;
      };
    },
    async complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          expected = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, pdfWindowOperations[0]);
        for (const count of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(calls, expected);
        assert.equal(checked, expected);
        assert.deepEqual(input, before);
        assert.equal(createHash('sha256').update(input).digest('hex'), pdfInspectDescriptor.sha256);
        const document = await PDFDocument.load(input, { updateMetadata: false }),
          text = await nativePdf().extractText(input);
        assert.equal(document.getPageCount(), pdfInspectExpected.pages);
        assert.equal(document.isEncrypted, false);
        assert.equal(document.getTitle(), pdfInspectExpected.title);
        assert.equal(document.getAuthor(), pdfInspectExpected.author);
        assert.equal(text.length, 1);
        assert.equal(text[0].page, 1);
        assert.equal(text[0].items.map((item) => item.text).join(''), pdfFixture.first);
        for (const item of text[0].items)
          for (const name of ['x', 'y', 'width', 'height']) assert.ok(Number.isFinite(item[name]));
        return {
          actualInspectOperations: checked,
          checkedInspectionReports: checked,
          inspectedPages: checked * pdfInspectDescriptor.pages,
          consumedInputBytes: input.length * checked,
          inputSha256: pdfInspectDescriptor.sha256,
          reportBytes,
          reportSha256: digest.digest('hex'),
          independentPdfLibPages: document.getPageCount(),
          independentPdfJsPages: text.length,
          independentTextVerified: true,
          inputUnchanged: true,
          retainedReportsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        input.fill(0);
        before.fill(0);
      }
    },
  };
}

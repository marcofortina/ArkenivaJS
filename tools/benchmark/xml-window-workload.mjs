// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { nativeXml, xmlInvoice } from './xml-workload.mjs';

export const xmlWindowOperations = Object.freeze(['parse-invoice', 'stringify-invoice']);

/** Independently parse serialized XML after its operation timer, with bounded retained state. */
export function xmlWindowWorkload(service, fixture) {
  const { source, expected } = xmlInvoice(fixture),
    before = Buffer.from(source),
    independent = nativeXml(),
    plain = (value) => JSON.parse(JSON.stringify(value));
  let selected,
    calls = 0,
    checked = 0,
    outputBytes = 0,
    completed = false;
  const work = (operation) => async () => {
    assert.equal(completed, false);
    assert.equal(selected, operation);
    calls++;
    return operation === 'parse-invoice' ? service.parse(source) : service.stringify(expected);
  };
  return {
    workload: Object.fromEntries(
      xmlWindowOperations.map((operation) => [operation, work(operation)]),
    ),
    validate(operation) {
      assert.ok(xmlWindowOperations.includes(operation));
      assert.ok(selected === undefined || selected === operation);
      selected = operation;
      return async (value) => {
        assert.equal(completed, false);
        assert.ok(checked < calls);
        if (operation === 'parse-invoice') assert.deepEqual(plain(value), expected);
        else {
          assert.equal(typeof value, 'string');
          const bytes = Buffer.byteLength(value);
          assert.ok(bytes > 0 && bytes <= 8192);
          assert.deepEqual(plain(await independent.parse(value)), expected);
          outputBytes += bytes;
        }
        checked++;
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          count = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, selected);
        assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.equal(calls, count);
        assert.equal(checked, count);
        assert.deepEqual(source, before);
        assert.deepEqual(expected, xmlInvoice(fixture).expected);
        return {
          actualCallbacks: calls,
          checkedDocuments: checked,
          independentSerializedParseChecks: selected === 'stringify-invoice' ? checked : 0,
          observedEncodedOutputBytes: outputBytes,
          inputUnchanged: true,
          retainedDocumentsAfterCompletion: 0,
        };
      } finally {
        source.fill(0);
        before.fill(0);
      }
    },
  };
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { nativeXml, xmlFixture } from './xml-workload.mjs';

const digest = (value) => createHash('sha256').update(value).digest('hex');
const maximumCallbacks = 120;
const maximumRetainedBytes = 131072;
const plain = (value) => JSON.parse(JSON.stringify(value));

/** Keep mixed content, namespace prefixes and leading zeros in one fixed document. */
export function xmlDocumentFixture() {
  return {
    source: `<p:r xmlns:p="${xmlFixture.namespace}" p:id="001">before<p:c code="0007">${xmlFixture.marker} &amp; €</p:c>after<![CDATA[<raw>&]]><!--kept--></p:r>`,
    document: {
      root: {
        'p:r': [
          { '#text': 'before' },
          { 'p:c': [{ '#text': xmlFixture.marker + ' & €' }], ':@': { '@_code': '0007' } },
          { '#text': 'after' },
          { '#cdata': [{ '#text': '<raw>&' }] },
          { '#comment': [{ '#text': 'kept' }] },
        ],
        ':@': { '@_xmlns:p': xmlFixture.namespace, '@_p:id': '001' },
      },
    },
  };
}

/** Retain bounded private results for independent checks after all timed callbacks. */
export function xmlDocumentWorkload(service) {
  const fixture = xmlDocumentFixture(),
    expected = JSON.stringify(fixture.document),
    results = { 'parse-ordered-document': [], 'stringify-ordered-document': [] };
  let retainedBytes = 0,
    complete = false;
  function retain(operation, encoded) {
    assert.equal(complete, false);
    assert.ok(
      results[operation].length < maximumCallbacks,
      'The XML result count bound was exceeded',
    );
    assert.equal(typeof encoded, 'string');
    const bytes = Buffer.byteLength(encoded);
    assert.ok(
      bytes > 0 && bytes <= 8192 && retainedBytes + bytes <= maximumRetainedBytes,
      'The XML result byte bound was exceeded',
    );
    results[operation].push(encoded);
    retainedBytes += bytes;
  }
  return {
    workload: {
      async 'parse-ordered-document'() {
        assert.equal(complete, false);
        assert.ok(results['parse-ordered-document'].length < maximumCallbacks);
        const document = plain(await service.parse(fixture.source));
        assert.deepEqual(document, fixture.document);
        retain('parse-ordered-document', JSON.stringify(document));
        return true;
      },
      async 'stringify-ordered-document'() {
        assert.equal(complete, false);
        assert.ok(results['stringify-ordered-document'].length < maximumCallbacks);
        const encoded = await service.stringify(fixture.document);
        assert.equal(JSON.stringify(fixture.document), expected);
        retain('stringify-ordered-document', encoded);
        return true;
      },
    },
    async complete(records) {
      assert.equal(complete, false);
      complete = true;
      try {
        assert.equal(records.length, 2);
        assert.deepEqual(records.map((row) => row.operation).sort(), Object.keys(results).sort());
        const independent = nativeXml(),
          checked = {};
        assert.deepEqual(plain(await independent.parse(fixture.source)), fixture.document);
        assert.equal(JSON.stringify(fixture.document), expected);
        for (const record of records) {
          assert.ok(Number.isSafeInteger(record.sampleCount) && record.sampleCount > 0);
          assert.ok(Number.isSafeInteger(record.warmupIterations) && record.warmupIterations >= 0);
          const count = record.sampleCount + record.warmupIterations,
            encodedResults = results[record.operation],
            hash = createHash('sha256');
          assert.ok(Number.isSafeInteger(count) && count > 0 && count <= maximumCallbacks);
          assert.equal(encodedResults.length, count);
          for (const encoded of encodedResults) {
            const document =
              record.operation === 'parse-ordered-document'
                ? JSON.parse(encoded)
                : plain(await independent.parse(encoded));
            assert.deepEqual(document, fixture.document);
            hash.update(encoded);
          }
          checked[record.operation] = {
            actualCallbacks: count,
            independentlyCheckedResults: count,
            resultSequenceSha256: hash.digest('hex'),
          };
        }
        return {
          operations: checked,
          inputBytes: Buffer.byteLength(fixture.source),
          inputSha256: digest(fixture.source),
          documentSha256: digest(expected),
          retainedResultBytes: retainedBytes,
          resultsRetiredAfterCompletion: true,
          completeDocumentVerified: true,
          unchangedSerializationInput: true,
          filesWritten: 0,
        };
      } finally {
        for (const values of Object.values(results)) values.length = 0;
      }
    },
  };
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataXmlPlugin, XML_CAPABILITY } from '@arkenivajs/data-xml';
import { nativeXml, xmlSettings, xmlFixture } from '../xml-workload.mjs';
import { xmlDocumentFixture, xmlDocumentWorkload } from '../xml-document-workload.mjs';

const records = (sampleCount = 1, warmupIterations = 0) =>
  ['parse-ordered-document', 'stringify-ordered-document'].map((operation) => ({
    operation,
    sampleCount,
    warmupIterations,
  }));

test('Native and public XML callbacks retain complete ordered content without private report values', async () => {
  const app = await createApplication({
    service: { name: 'xml-document-unit', version: '1.0.0', environment: 'test' },
    plugins: [dataXmlPlugin(xmlSettings)],
  });
  try {
    await app.start();
    for (const service of [nativeXml(), app.resolve(XML_CAPABILITY)]) {
      const state = xmlDocumentWorkload(service);
      for (const callback of Object.values(state.workload))
        for (let index = 0; index < 5; index++) assert.equal(await callback(), true);
      const completed = await state.complete(records(3, 2));
      for (const operation of Object.values(completed.operations)) {
        assert.equal(operation.actualCallbacks, 5);
        assert.equal(operation.independentlyCheckedResults, 5);
        assert.match(operation.resultSequenceSha256, /^[a-f0-9]{64}$/);
      }
      assert.equal(completed.inputBytes, Buffer.byteLength(xmlDocumentFixture().source));
      assert.equal(completed.completeDocumentVerified, true);
      assert.equal(completed.resultsRetiredAfterCompletion, true);
      assert.equal(completed.filesWritten, 0);
      for (const value of Object.values(xmlFixture))
        assert.equal(JSON.stringify(completed).includes(value), false);
      await assert.rejects(state.workload['parse-ordered-document']());
      await assert.rejects(state.complete(records(3, 2)));
    }
  } finally {
    await app.stop();
  }
});

test('Wrong or malformed serialized XML cannot qualify as a completed result', async () => {
  for (const encoded of ['<wrong/>', '<p:r>']) {
    const state = xmlDocumentWorkload({ ...nativeXml(), stringify: async () => encoded });
    for (const callback of Object.values(state.workload)) await callback();
    await assert.rejects(state.complete(records()));
    await assert.rejects(state.workload['stringify-ordered-document']());
  }
});

test('Altered parsed content, mutated writer input and oversized output fail closed', async () => {
  const badParser = xmlDocumentWorkload({ parse: async () => ({ root: { wrong: [] } }) });
  await assert.rejects(badParser.workload['parse-ordered-document']());
  const mutating = xmlDocumentWorkload({
    async stringify(document) {
      document.root[':@']['@_p:id'] = '002';
      return '<wrong/>';
    },
  });
  await assert.rejects(mutating.workload['stringify-ordered-document']());
  const oversized = xmlDocumentWorkload({ stringify: async () => 'x'.repeat(8193) });
  await assert.rejects(oversized.workload['stringify-ordered-document'](), /byte bound/);
});

test('Incomplete or duplicated phase records cannot claim independently checked callbacks', async () => {
  for (const phase of [
    [],
    [records()[0], records()[0]],
    records(2),
    records(null),
    records(1, -1),
  ]) {
    const state = xmlDocumentWorkload(nativeXml());
    for (const callback of Object.values(state.workload)) await callback();
    await assert.rejects(state.complete(phase));
    await assert.rejects(state.workload['parse-ordered-document']());
  }
});

test('XML observation overflow is explicit and cannot invoke an additional parser', async () => {
  let calls = 0;
  const native = nativeXml(),
    state = xmlDocumentWorkload({
      ...native,
      parse(input) {
        calls++;
        return native.parse(input);
      },
    });
  for (let index = 0; index < 120; index++) await state.workload['parse-ordered-document']();
  await assert.rejects(state.workload['parse-ordered-document']());
  assert.equal(calls, 120);
  await assert.rejects(state.complete(records(120)));
});

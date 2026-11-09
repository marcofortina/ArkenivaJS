// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataXmlPlugin, XML_CAPABILITY } from '@arkenivajs/data-xml';
import { nativeXml, xmlSettings, xmlFixture } from '../xml-workload.mjs';
import { xmlWindowOperations, xmlWindowWorkload } from '../xml-window-workload.mjs';

test('Native and public XML windows independently check each document without retained payloads', async () => {
  const app = await createApplication({
    service: { name: 'xml-window-test', version: '1.0.0', environment: 'test' },
    plugins: [dataXmlPlugin(xmlSettings)],
  });
  try {
    await app.start();
    for (const service of [nativeXml(), app.resolve(XML_CAPABILITY)])
      for (const operation of xmlWindowOperations) {
        const active = xmlWindowWorkload(service, xmlFixture),
          check = active.validate(operation);
        assert.throws(() => active.validate('unknown'));
        for (let index = 0; index < 3; index++) await check(await active.workload[operation]());
        const summary = active.complete([{ operation, helperCalls: 2, warmupHelperCalls: 1 }]);
        assert.equal(summary.actualCallbacks, 3);
        assert.equal(summary.checkedDocuments, 3);
        assert.equal(
          summary.independentSerializedParseChecks,
          operation.startsWith('stringify') ? 3 : 0,
        );
        assert.equal(summary.inputUnchanged, true);
        assert.equal(summary.retainedDocumentsAfterCompletion, 0);
        await assert.rejects(active.workload[operation]());
      }
  } finally {
    await app.stop();
  }
});

test('XML writer checks reject malformed, incorrect and DTD output before counting success', async () => {
  for (const value of [undefined, '<bad/>', '<broken', '<!DOCTYPE r><r/>']) {
    const active = xmlWindowWorkload({ stringify: async () => value }, xmlFixture),
      check = active.validate('stringify-invoice');
    await assert.rejects(check(await active.workload['stringify-invoice']()));
    assert.throws(() =>
      active.complete([{ operation: 'stringify-invoice', helperCalls: 1, warmupHelperCalls: 0 }]),
    );
  }
  const native = nativeXml(),
    mutated = xmlWindowWorkload(
      {
        async stringify(value) {
          value.root.invoice[1].amount[0]['#text'] = 'changed';
          return native.stringify(value);
        },
      },
      xmlFixture,
    );
  await mutated.validate('stringify-invoice')(await mutated.workload['stringify-invoice']());
  assert.throws(() =>
    mutated.complete([{ operation: 'stringify-invoice', helperCalls: 1, warmupHelperCalls: 0 }]),
  );
});

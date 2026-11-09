// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataJsonPlugin, JSON_CAPABILITY } from '@arkenivajs/data-json';
import { nativeJson, jsonSettings, jsonProjection } from '../json-workload.mjs';
import { jsonWindowOperations, jsonWindowWorkload } from '../json-window-workload.mjs';

const fixture = { marker: 'owned-json-window-private-value' };

test(
  'Checked native and public JSON operations consume every actual result',
  { timeout: 30000 },
  async () => {
    const app = await createApplication({
      service: { name: 'json-window-test', version: '1.0.0', environment: 'test' },
      plugins: [dataJsonPlugin(jsonSettings())],
    });
    try {
      await app.start();
      for (const service of [nativeJson(), app.resolve(JSON_CAPABILITY)])
        for (const operation of jsonWindowOperations) {
          const active = jsonWindowWorkload(service, fixture),
            check = active.validate(operation);
          assert.throws(() => active.validate('unknown'));
          assert.throws(() => check(undefined));
          for (let index = 0; index < 3; index++) check(active.workload[operation]());
          const result = active.complete([{ operation, helperCalls: 2, warmupHelperCalls: 1 }]);
          assert.equal(result.actualCallbacks, 3);
          assert.equal(result.checkedResults, 3);
          assert.equal(result.inputUnchanged, true);
          assert.equal(result.retainedResultsAfterCompletion, 0);
          assert.throws(() => active.workload[operation]());
          assert.throws(() => active.complete([]));
        }
    } finally {
      await app.stop();
    }
  },
);

test('Checked JSON completion rejects missing validation, changed inputs and wrong projections', () => {
  const unchecked = jsonWindowWorkload(nativeJson(), fixture);
  unchecked.workload.parse();
  assert.throws(() =>
    unchecked.complete([{ operation: 'parse', helperCalls: 1, warmupHelperCalls: 0 }]),
  );
  const mutating = jsonWindowWorkload(
    {
      stringify(value) {
        const text = JSON.stringify(value);
        value.id = 'changed';
        return text;
      },
    },
    fixture,
  );
  mutating.validate('stringify')(mutating.workload.stringify());
  assert.throws(() =>
    mutating.complete([{ operation: 'stringify', helperCalls: 1, warmupHelperCalls: 0 }]),
  );
  const wrong = jsonWindowWorkload({ transform: () => ({}) }, fixture);
  assert.throws(() => wrong.validate('transform')(wrong.workload.transform()));
  const omitted = jsonWindowWorkload(
    { transform: () => ({ ...jsonProjection(fixture), omitted: undefined }) },
    fixture,
  );
  assert.throws(() => omitted.validate('transform')(omitted.workload.transform()));
  const extra = jsonWindowWorkload(nativeJson(), fixture);
  extra.validate('parse')(extra.workload.parse());
  extra.workload.stringify();
  assert.throws(() =>
    extra.complete([{ operation: 'parse', helperCalls: 1, warmupHelperCalls: 0 }]),
  );
});

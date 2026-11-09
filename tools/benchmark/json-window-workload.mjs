// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { jsonCorpus, jsonProjection, jsonSettings } from './json-workload.mjs';

export const jsonWindowOperations = Object.freeze(['parse', 'stringify', 'validate', 'transform']);

/** Validate every fixed-corpus result without accumulating returned payloads. */
export function jsonWindowWorkload(service, fixture) {
  const input = jsonCorpus(fixture),
    source = JSON.stringify(input),
    expected = jsonProjection(fixture),
    settings = jsonSettings(),
    mappingId = settings.mappings.ids[0],
    mapping = settings.mappings.get(mappingId);
  const counts = new Map(jsonWindowOperations.map((name) => [name, { calls: 0, checked: 0 }]));
  let completed = false;
  const plain = (value) => JSON.parse(JSON.stringify(value));
  const capture = (operation, action) => () => {
    assert.equal(completed, false);
    counts.get(operation).calls++;
    return action();
  };
  return {
    workload: {
      parse: capture('parse', () => service.parse(source)),
      stringify: capture('stringify', () => service.stringify(input)),
      validate: capture('validate', () => service.validate(input, mapping.inputSchemaId)),
      transform: capture('transform', () => service.transform(input, mappingId)),
    },
    validate(operation) {
      assert.ok(jsonWindowOperations.includes(operation));
      return (value) => {
        assert.equal(completed, false);
        if (operation === 'stringify') assert.equal(value, source);
        else if (operation === 'validate') {
          assert.equal(value.valid, true);
          assert.deepEqual(plain(value.value), input);
          assert.deepEqual(plain(value.errors), []);
        } else {
          assert.deepEqual(plain(value), operation === 'parse' ? input : expected);
          assert.equal(Object.hasOwn(value, 'nullable'), true);
          if (operation === 'transform') assert.equal(Object.hasOwn(value, 'omitted'), false);
        }
        counts.get(operation).checked++;
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      assert.equal(records.length, 1);
      const record = records[0],
        count = counts.get(record.operation),
        expectedCalls = record.helperCalls + record.warmupHelperCalls;
      assert.ok(count && Number.isSafeInteger(expectedCalls) && expectedCalls > 0);
      assert.equal(count.calls, expectedCalls);
      assert.equal(count.checked, expectedCalls);
      for (const [operation, other] of counts)
        if (operation !== record.operation) assert.deepEqual(other, { calls: 0, checked: 0 });
      assert.equal(JSON.stringify(input), source);
      assert.deepEqual(input, jsonCorpus(fixture));
      return {
        actualCallbacks: count.calls,
        checkedResults: count.checked,
        inputUnchanged: true,
        retainedResultsAfterCompletion: 0,
      };
    },
  };
}

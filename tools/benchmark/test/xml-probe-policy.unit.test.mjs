// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { xmlFunctionalProbeRate } from '../xml-probe-policy.mjs';

test('XML functional probes keep five offers by default and explicitly permit one', () => {
  assert.equal(xmlFunctionalProbeRate(), 5);
  assert.equal(xmlFunctionalProbeRate(undefined), 5);
  assert.equal(xmlFunctionalProbeRate('5'), 5);
  assert.equal(xmlFunctionalProbeRate('1'), 1);
});

test('XML functional probes reject malformed, coerced and undeclared rates', () => {
  for (const value of [
    null,
    true,
    false,
    1,
    5,
    NaN,
    {},
    [],
    '',
    '0',
    '2',
    '20',
    '01',
    '05',
    '+1',
    '1.0',
    '1e0',
    ' 1',
    '1 ',
    '1\n',
  ])
    assert.throws(() => xmlFunctionalProbeRate(value), /Select exactly 1 or 5/);
});

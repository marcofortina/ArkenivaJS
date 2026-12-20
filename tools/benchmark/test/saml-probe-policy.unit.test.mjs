// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { samlFunctionalProbeRate } from '../saml-probe-policy.mjs';

test('SAML functional probes keep five offers by default and explicitly permit one', () => {
  assert.equal(samlFunctionalProbeRate(), 5);
  assert.equal(samlFunctionalProbeRate(undefined), 5);
  assert.equal(samlFunctionalProbeRate('5'), 5);
  assert.equal(samlFunctionalProbeRate('1'), 1);
});

test('SAML functional probes reject malformed, coerced and undeclared rates', () => {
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
    assert.throws(() => samlFunctionalProbeRate(value), /Select exactly 1 or 5/);
});

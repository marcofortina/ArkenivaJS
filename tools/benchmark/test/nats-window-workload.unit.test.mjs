// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { natsWindowWorkload } from '../nats-window-workload.mjs';

test('Invalid NATS window capacities reject before requiring a verified service or opening I/O', () => {
  for (const maxCalls of [0, 4801, 1.5, NaN, Infinity])
    assert.throws(() => natsWindowWorkload({}, {}, { maxCalls }));
});

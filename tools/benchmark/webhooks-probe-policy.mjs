// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

/** Keep the default load separate from the shared-runner functional probe. */
export function webhooksFunctionalProbeRate(value = '5') {
  assert.ok(
    typeof value === 'string' && ['1', '5'].includes(value),
    'Select exactly 1 or 5 webhook functional offers per second',
  );
  return Number(value);
}

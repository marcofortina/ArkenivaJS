// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { configFixture, configWorkload } from './config-workload.mjs';

export const configWindowOperations = Object.freeze([
  'get',
  'require',
  'has',
  'snapshot',
  'reload',
]);

/** Read back the committed configuration after every awaited reload. */
export function configWindowWorkload(service) {
  const workload = configWorkload(service);
  return {
    ...workload,
    async reload() {
      await workload.reload();
      return service.get('count');
    },
  };
}

/** Validate actual read results and each committed reload in the fixed corpus. */
export function configWindowValidator(operation, fixture = configFixture) {
  assert.ok(configWindowOperations.includes(operation));
  let next = 1;
  return (value) => {
    if (operation === 'snapshot') {
      assert.ok(Object.isFrozen(value));
      assert.deepEqual(
        { ...value },
        { count: 4, label: fixture.marker, enabled: true, nullable: null },
      );
    } else if (operation === 'reload') {
      next = 3 - next;
      assert.equal(value, next, 'Reload must expose the newly committed configuration value');
    } else assert.equal(value, operation === 'has' ? true : 4);
  };
}

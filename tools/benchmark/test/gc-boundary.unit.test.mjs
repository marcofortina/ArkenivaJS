// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

for (const implementation of ['parent', 'csrf'])
  test(
    'Actual forced GC captures the final ' +
      implementation +
      ' event and excludes post-window work',
    { timeout: 15000 },
    async () => {
      const result = await promisify(execFile)(
        process.execPath,
        [
          '--expose-gc',
          '--max-old-space-size=256',
          fileURLToPath(new URL('./fixtures/gc-boundary-worker.mjs', import.meta.url)),
          implementation,
        ],
        {
          timeout: 10000,
          maxBuffer: 65536,
          env: { LANG: 'C.UTF-8', TZ: 'UTC', NODE_ENV: 'test' },
        },
      );
      assert.equal(result.stderr, '');
      const observed = JSON.parse(result.stdout);
      assert.equal(observed.count, observed.independentInWindow);
      assert.ok(observed.independentOutside >= 1);
      assert.equal(observed.cpuCapturedBeforeDrain, true);
      assert.equal(observed.residentAllocationExcluded, true);
      assert.equal(observed.synchronousShapePreserved, true);
    },
  );

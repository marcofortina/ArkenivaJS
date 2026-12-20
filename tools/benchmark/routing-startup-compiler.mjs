// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url),
  fromFastify = createRequire(require.resolve('fastify')),
  Router = fromFastify('find-my-way'),
  version = fromFastify('find-my-way/package.json').version,
  active = new WeakSet();

/** Observe the pinned upstream per-method compiler without retaining paths or handlers. */
export function observeStartupRouterCompilation() {
  assert.equal(
    version,
    '9.10.0',
    'Review the upstream compiler observer before changing its version',
  );
  const prototype = Router.prototype,
    descriptor = Object.getOwnPropertyDescriptor(prototype, '_on');
  assert.ok(
    descriptor &&
      typeof descriptor.value === 'function' &&
      descriptor.writable &&
      descriptor.configurable,
    'The reviewed upstream compiler entry must remain replaceable',
  );
  assert.equal(active.has(prototype), false, 'A compiler observer already owns this process');
  const original = descriptor.value;
  let attempted = 0,
    compiled = 0,
    rejected = 0,
    restored = false;
  function observe(...args) {
    attempted++;
    try {
      const result = Reflect.apply(original, this, args);
      compiled++;
      return result;
    } catch (error) {
      rejected++;
      throw error;
    }
  }
  Object.defineProperty(prototype, '_on', { ...descriptor, value: observe });
  active.add(prototype);
  const owned = () => Object.getOwnPropertyDescriptor(prototype, '_on')?.value === observe;
  return Object.freeze({
    snapshot() {
      assert.ok(!restored && owned(), 'Compiler observation ownership changed');
      return Object.freeze({
        library: 'find-my-way',
        version,
        attempted,
        compiled,
        rejected,
        scope:
          'Actual synchronous per-method upstream compiler entries across all routers in this otherwise server-free process; includes generated framework routes, not registry validation or internal tree nodes',
      });
    },
    restore() {
      if (restored) return;
      assert.ok(owned(), 'Compiler observation ownership changed before restoration');
      Object.defineProperty(prototype, '_on', descriptor);
      active.delete(prototype);
      restored = true;
    },
    isRestored() {
      return restored && Object.getOwnPropertyDescriptor(prototype, '_on')?.value === original;
    },
  });
}

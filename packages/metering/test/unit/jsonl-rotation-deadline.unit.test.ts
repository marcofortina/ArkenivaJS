// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { KitError } from '@arkenivajs/core';
import { createJsonlExporter, parseMeteringEvent, type MeterExporter } from '@arkenivajs/metering';
import { records } from '../fixtures/events.js';

test(
  'JSONL rotation preserves its export deadline with bounded retention metadata latency',
  { timeout: 30000 },
  async (t) => {
    const workspace = await fs.mkdtemp(join(tmpdir(), 'arkeniva-rotation-deadline-')),
      path = join(workspace, 'events.jsonl'),
      events = await records(200),
      nativeLstat = fs.lstat,
      expected = new Set(Array.from({ length: 32 }, (_value, index) => path + '.' + (index + 1))),
      observed = new Set<string>();
    let exporter: MeterExporter | undefined,
      armed = false;
    t.mock.method(fs, 'lstat', (async (...args: unknown[]) => {
      if (armed && typeof args[0] === 'string' && expected.has(args[0])) {
        observed.add(args[0]);
        // Model bounded metadata latency while preserving every actual no-follow lookup.
        await delay(200);
      }
      return Reflect.apply(nativeLstat, fs, args);
    }) as typeof fs.lstat);
    syncBuiltinESMExports();
    try {
      exporter = await createJsonlExporter({
        workspace,
        path: 'events.jsonl',
        maxFileBytes: 65536,
        retainedFiles: 32,
      });
      armed = true;
      await exporter.export(events, { timeoutMs: 5000 });
      await exporter.close();
      assert.deepEqual(observed, expected);
      const actual = new Set<string>();
      for (const name of await fs.readdir(workspace)) {
        assert.match(name, /^events\.jsonl(?:\.\d+)?$/);
        const location = join(workspace, name),
          info = await fs.stat(location),
          encoded = await fs.readFile(location, 'utf8');
        assert.ok(info.size <= 65536 && (info.mode & 0o777) === 0o600);
        assert.ok(encoded.endsWith('\n'));
        for (const line of encoded.trim().split('\n')) {
          const event = parseMeteringEvent(JSON.parse(line));
          assert.equal(actual.has(event.eventId), false);
          actual.add(event.eventId);
        }
      }
      assert.equal(actual.size, events.length);
      for (const event of events) assert.ok(actual.has(event.eventId));
    } finally {
      await exporter?.close();
      t.mock.restoreAll();
      syncBuiltinESMExports();
      await fs.rm(workspace, { recursive: true, force: true });
    }
  },
);

test('JSONL rotation refuses unsafe retained paths without touching their external targets', async () => {
  for (const slot of [1, 16, 32]) {
    const workspace = await fs.mkdtemp(join(tmpdir(), 'arkeniva-rotation-ownership-')),
      target = join(workspace, 'protected'),
      path = join(workspace, 'events.jsonl.' + slot),
      events = await records(200);
    const exporter = await createJsonlExporter({
      workspace,
      path: 'events.jsonl',
      maxFileBytes: 65536,
      retainedFiles: 32,
    });
    try {
      await fs.writeFile(target, 'preserve-owned-target\n', { mode: 0o600 });
      await fs.symlink(target, path);
      await assert.rejects(
        exporter.export(events, {}),
        (error: unknown) => error instanceof KitError && error.code === 'EK_METER_EXPORT',
      );
      assert.equal(await fs.readFile(target, 'utf8'), 'preserve-owned-target\n');
      assert.ok((await fs.lstat(path)).isSymbolicLink());
    } finally {
      await exporter.close();
      await fs.rm(workspace, { recursive: true, force: true });
    }
  }
});

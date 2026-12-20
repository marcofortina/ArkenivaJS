// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { KitError } from '@arkenivajs/core';
import { createJsonlExporter, type MeterExporter } from '@arkenivajs/metering';
import { records } from '../fixtures/events.js';

test('A partial JSONL append preserves acknowledged records and poisons uncertain subsequent exports', async (t) => {
  const workspace = await fs.mkdtemp(join(tmpdir(), 'arkeniva-batch-failure-')),
    path = join(workspace, 'events.jsonl'),
    events = await records(4),
    originalOpen = fs.open;
  const handles: FileHandle[] = [];
  let exporter: MeterExporter | undefined,
    inject = false,
    partialWrites = 0;
  t.mock.method(fs, 'open', async (...args: Parameters<typeof fs.open>) => {
    const handle = await Reflect.apply(originalOpen, fs, args);
    handles.push(handle);
    if (args[0] === path) {
      const originalWrite = handle.writeFile;
      t.mock.method(handle, 'writeFile', (async (...values: unknown[]) => {
        if (!inject) return Reflect.apply(originalWrite, handle, values);
        const encoded = String(values[0]);
        await handle.write(Buffer.from(encoded).subarray(0, Math.floor(encoded.length / 2)));
        partialWrites++;
        throw Object.assign(new Error('Injected partial append failure'), { code: 'EIO' });
      }) as FileHandle['writeFile']);
    }
    return handle;
  });
  syncBuiltinESMExports();
  try {
    exporter = await createJsonlExporter({ workspace, path: 'events.jsonl' });
    await exporter.export(events.slice(0, 1), {});
    const acknowledged = await fs.readFile(path);
    inject = true;
    await assert.rejects(
      exporter.export(events.slice(1), {}),
      (error: unknown) => error instanceof KitError && error.code === 'EK_METER_EXPORT',
    );
    assert.equal(partialWrites, 1);
    assert.deepEqual(await fs.readFile(path), acknowledged);
    await assert.rejects(
      exporter.export(events.slice(1), {}),
      (error: unknown) => error instanceof KitError && error.code === 'EK_METER_EXPORT',
    );
    assert.equal(partialWrites, 1);
    await exporter.close();
    assert.ok(handles.every((handle) => handle.fd === -1));
    await assert.rejects(fs.stat(path + '.lock'));
  } finally {
    await exporter?.close();
    t.mock.restoreAll();
    syncBuiltinESMExports();
    await Promise.all(handles.map((handle) => handle.close()));
    await fs.rm(workspace, { recursive: true, force: true });
  }
});

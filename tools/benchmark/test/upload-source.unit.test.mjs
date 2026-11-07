// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { createUploadSource, maximumUploadProbeBytes } from '../upload-source.mjs';

function reference(marker, bytes) {
  const pattern = Buffer.from(marker, 'utf8');
  return Buffer.from(Array.from({ length: bytes }, (_, index) => pattern[index % pattern.length]));
}

test('Upload sources preserve byte phase across Unicode patterns and fragmented boundaries', () => {
  for (const marker of ['x', 'abc', 'owned-upload-content-π', '€🙂', '\ud800']) {
    for (const bytes of [0, 1, 7, 8191, 8192, 8193, 65537, 262147]) {
      const source = createUploadSource(marker, bytes, [1, 7, 1024, 8192]),
        chunks = [...source.chunks()],
        expected = reference(marker, bytes);
      assert.ok(chunks.every((chunk) => chunk.length >= 1 && chunk.length <= 8192));
      assert.deepEqual(Buffer.concat(chunks), expected);
      assert.equal(source.bytes, bytes);
      assert.equal(source.digest, createHash('sha256').update(expected).digest('hex'));
      assert.ok(source.allocatedPatternBytes <= 8192 + Buffer.byteLength(marker) * 2 - 1);
    }
  }
});

test('Every upload traversal owns its cursor and captures the chunk schedule', () => {
  const sizes = [3, 11],
    source = createUploadSource('owned-π', 65537, sizes);
  sizes[0] = 8192;
  const first = source.chunks(),
    second = source.chunks();
  assert.equal(first.next().value.length, 3);
  assert.equal(first.next().value.length, 11);
  assert.equal(second.next().value.length, 3);
  const expected = reference('owned-π', 65537);
  assert.deepEqual(Buffer.concat([...source.chunks()]), expected);
  assert.deepEqual(Buffer.concat([...source.chunks()]), expected);
  assert.equal(Object.isFrozen(source), true);
});

test('Invalid upload sizes and chunk schedules fail before traversing a source', () => {
  for (const bytes of [-1, 0.5, NaN, Infinity, maximumUploadProbeBytes + 1, '1'])
    assert.throws(() => createUploadSource('owned', bytes));
  for (const sizes of [[], [0], [-1], [8193], [0.5], [NaN], Array(33).fill(1), '8192'])
    assert.throws(() => createUploadSource('owned', 65537, sizes));
  for (const marker of ['', 'a'.repeat(8193), null, 1])
    assert.throws(() => createUploadSource(marker, 65537));
});

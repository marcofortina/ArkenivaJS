// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

export const maximumUploadProbeBytes = 1024 ** 3;

/** Repeat UTF-8 bytes without allocating the complete synthetic file. */
export function createUploadSource(marker, bytes, chunkSizes = [8192]) {
  assert.equal(typeof marker, 'string');
  const pattern = Buffer.from(marker, 'utf8');
  assert.ok(pattern.length >= 1 && pattern.length <= 8192, 'Invalid upload pattern size');
  assert.ok(
    Number.isSafeInteger(bytes) && bytes >= 0 && bytes <= maximumUploadProbeBytes,
    'The synthetic upload size must be an integer from zero to one GiB',
  );
  assert.ok(
    Array.isArray(chunkSizes) &&
      chunkSizes.length >= 1 &&
      chunkSizes.length <= 32 &&
      chunkSizes.every((size) => Number.isSafeInteger(size) && size >= 1 && size <= 8192),
    'Upload chunk sizes must contain one to 32 integers from one to 8192',
  );
  const sizes = [...chunkSizes],
    block = Buffer.alloc(Math.max(...sizes) + pattern.length - 1);
  block.fill(pattern);
  function* chunks() {
    let remaining = bytes,
      phase = 0,
      turn = 0;
    while (remaining > 0) {
      const size = Math.min(remaining, sizes[turn++ % sizes.length]);
      yield block.subarray(phase, phase + size);
      remaining -= size;
      phase = (phase + size) % pattern.length;
    }
  }
  const hash = createHash('sha256');
  for (const chunk of chunks()) hash.update(chunk);
  return Object.freeze({
    bytes,
    digest: hash.digest('hex'),
    maximumChunkBytes: Math.max(...sizes),
    allocatedPatternBytes: block.length + pattern.length,
    chunks,
  });
}

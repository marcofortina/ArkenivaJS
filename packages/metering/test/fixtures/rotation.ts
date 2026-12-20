// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';

/** Check the owned rotation and read its bytes without resolving the path again. */
export async function readRotation(path: string) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    assert.ok(info.isFile());
    assert.equal(info.nlink, 1);
    assert.ok(info.size <= 65_536);
    assert.equal(info.mode & 0o777, 0o600);
    const text = await file.readFile('utf8');
    assert.equal(Buffer.byteLength(text), info.size);
    return text;
  } finally {
    await file.close();
  }
}

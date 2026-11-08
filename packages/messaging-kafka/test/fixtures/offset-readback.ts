// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { setImmediate as nextTurn } from 'node:timers/promises';

export interface OffsetCommitObservation {
  readonly partition: number;
  readonly messageOffsetBefore: string;
  readonly requestedOffset: string;
  messageOffsetAfter: string | null;
  promiseFulfilled: boolean;
}

/** Preserve the first failed durable read while collecting one later diagnostic. */
export async function requireCommittedOffset(
  actual: string | undefined,
  expected: string,
  observations: readonly OffsetCommitObservation[],
  readAgain: () => Promise<string | undefined>,
): Promise<void> {
  if (actual === expected) return;
  let afterEventLoopTurn: string | null = null,
    diagnosticReadFailed = false;
  try {
    await nextTurn();
    afterEventLoopTurn = (await readAgain()) ?? null;
  } catch {
    diagnosticReadFailed = true;
  }
  assert.equal(
    actual,
    expected,
    'Final durable offset differs from completed manual commit calls: ' +
      JSON.stringify(observations) +
      '; subsequent readback: ' +
      JSON.stringify({ afterEventLoopTurn, diagnosticReadFailed }),
  );
}

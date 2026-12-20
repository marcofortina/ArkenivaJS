// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHmac, createSecretKey } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { countSensitiveValues } from './mfa-privacy.mjs';

// Each process consumes its own copy of the comparison key received over private IPC.
export function credentialIdentifier(bytes) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length === 32, 'Invalid comparison key');
  const key = createSecretKey(bytes);
  bytes.fill(0);
  return (value) => createHmac('sha256', key).update(value).digest('hex');
}

/** Check both whole values and serialized keys, including on failure paths. */
export function privateCredentialJson(raw, privateFingerprints, identify) {
  assert.equal(typeof identify, 'function');
  const corpus = new Set(privateFingerprints),
    comparisons = new Set([...corpus].map(identify));
  const assertPrivate = (value) => {
    assert.equal(
      countSensitiveValues(value, corpus, identify),
      0,
      'Credential observations contain private material',
    );
    assert.equal(
      countSensitiveValues(value, comparisons, identify),
      0,
      'Credential observations contain private comparison fingerprints',
    );
  };
  assertPrivate(raw);
  return (
    JSON.stringify(
      raw,
      (key, value) => {
        assertPrivate(key);
        if (typeof value === 'string') assertPrivate(value);
        return value;
      },
      2,
    ) + '\n'
  );
}

/** Retain one raw credential profile without treating it as accepted measurement evidence. */
export async function writeApiKeyObservation(
  directory,
  observation,
  privateFingerprints,
  identify,
) {
  const { mode, sourceCommit, workingTreeDirty, sourceFilesSha256, report, providerCalls } =
    observation;
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  const raw = {
    validation: 'UNVERIFIED',
    releaseGate: false,
    mode,
    sourceCommit,
    workingTreeDirty,
    sourceFilesSha256,
    report,
    providerCalls,
  };
  const serialized = privateCredentialJson(raw, privateFingerprints, identify);
  await writeFile(resolve(directory, mode.toLowerCase() + '-observations.json'), serialized, {
    mode: 0o600,
    flag: 'wx',
  });
}

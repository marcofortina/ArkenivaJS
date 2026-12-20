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

/** Keep issued and submitted wire credentials in the parent, outside the tag corpus. */
export function credentialGuard(issued, submitted) {
  for (const token of [issued, submitted])
    assert.ok(
      typeof token === 'string' &&
        /^ak1\.[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\.[A-Za-z0-9_-]{43}$/.test(
          token,
        ),
      'Invalid credential corpus',
    );
  const [, id, proof] = submitted.split('.'),
    [, originalId, originalProof] = issued.split('.');
  assert.ok(id === originalId, 'Credential corpus contains inconsistent IDs');
  const markers = [id, originalProof, proof];
  return {
    verifyInput(parts) {
      assert.ok(
        Array.isArray(parts) && parts.length === 5 && parts[3] === id && parts[4] === proof,
        'Credential verification input differs from the selected profile',
      );
    },
    inspect(data) {
      // Inspect decoded OTLP strings and property names, including embedded fragments.
      // No wire credential or secret component is converted into a comparison digest.
      const pending = [data],
        seen = new WeakSet();
      let visited = 0;
      while (pending.length) {
        const value = pending.pop();
        if (++visited > 1000000) throw new Error('Credential inspection capacity exceeded');
        if (typeof value === 'string') {
          if (value.length > 2097152) throw new Error('Credential inspection string too long');
          if (markers.some((marker) => value.includes(marker)))
            throw new Error('Credential observations contain private material');
        } else if (value && typeof value === 'object' && !seen.has(value)) {
          seen.add(value);
          for (const [key, field] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
            if (!('value' in field))
              throw new Error('Credential inspection requires data properties');
            if (pending.length + visited > 999998)
              throw new Error('Credential inspection capacity exceeded');
            pending.push(key, field.value);
          }
        }
      }
    },
  };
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

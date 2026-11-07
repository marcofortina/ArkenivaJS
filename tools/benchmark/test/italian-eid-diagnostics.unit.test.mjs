// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, rm, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { italianEidDiagnostic, retainedItalianEidEvidence } from '../italian-eid-diagnostics.mjs';

test('Identity diagnostics retain only fixed stage, allowlisted error code and nonnegative known counters', () => {
  const error = Object.assign(new Error('private-token'), {
    code: 'EK_EID_FEDERATION',
    claims: { subject: 'private-subject' },
  });
  assert.deepEqual(italianEidDiagnostic('protocol-consume', error, { acceptedTokens: 1 }), {
    stage: 'protocol-consume',
    errorCode: 'EK_EID_FEDERATION',
    counters: { acceptedTokens: 1 },
  });
  assert.deepEqual(italianEidDiagnostic('private-subject', { code: 'EK_PRIVATE_TOKEN' }), {
    stage: 'unknown',
    errorCode: 'other',
    counters: {},
  });
  for (const counters of [{ subject: 'private' }, { acceptedTokens: '1' }, { acceptedTokens: -1 }])
    assert.throws(() => italianEidDiagnostic('begin', error, counters));
});

test('Owned failed CLI and completed-profile snapshots remain in safe reporter evidence after temp cleanup', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'arkenivajs-eid-diagnostic-'));
  let retained;
  try {
    const failure = {
        validation: 'REJECTED',
        releaseGate: false,
        diagnostic: italianEidDiagnostic(
          'canonical-provider',
          { code: 'EK_EID_FEDERATION' },
          { userInfoRequests: 1, canonicalTokens: 0 },
        ),
      },
      snapshot = {
        validation: 'UNVERIFIED',
        releaseGate: false,
        mode: 'BASELINE',
        rawLatencyMs: [1, 2],
      };
    await writeFile(join(root, 'failure.json'), JSON.stringify(failure), { mode: 0o600 });
    await writeFile(join(root, 'measured-baseline-observations.json'), JSON.stringify(snapshot), {
      mode: 0o600,
    });
    retained = await retainedItalianEidEvidence(root, ['private-token']);
    assert.deepEqual(
      retained.files.map((file) => file.contents),
      [failure, snapshot],
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
  assert.equal(retained.files[0].contents.diagnostic.stage, 'canonical-provider');
  assert.equal(JSON.stringify(retained).includes('private-token'), false);
  t.diagnostic(JSON.stringify({ kind: 'retained-eid-diagnostic-proof', evidence: retained }));
});

test('Retained identity artifacts refuse raw tokens, key material and private fields before reporting', async () => {
  const root = await mkdtemp(join(tmpdir(), 'arkenivajs-eid-diagnostic-'));
  try {
    for (const value of [
      { subject: 'private-subject' },
      { payload: 'eyJheader.payload.signature' },
      { payload: '-----BEGIN PRIVATE KEY-----' },
      { samlResponse: 'private-wire-data' },
    ]) {
      await writeFile(join(root, 'failure.json'), JSON.stringify(value));
      await assert.rejects(retainedItalianEidEvidence(root, ['private-subject']));
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Retained identity evidence refuses a symlink instead of reading an unchecked replacement', async () => {
  const root = await mkdtemp(join(tmpdir(), 'arkenivajs-eid-diagnostic-'));
  try {
    await writeFile(join(root, 'private.json'), '{}');
    await symlink(join(root, 'private.json'), join(root, 'failure.json'));
    await assert.rejects(retainedItalianEidEvidence(root));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

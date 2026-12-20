// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { captureFile } from '../../../scripts/file-capture.mjs';
import {
  credentialIdentifier,
  credentialGuard,
  privateCredentialJson,
  writeApiKeyObservation,
} from '../apikey-observations.mjs';
import { rememberSensitiveValues } from '../mfa-privacy.mjs';

const fingerprint = credentialIdentifier(randomBytes(32));

/** Bind the mode, identity and contents of each observation to a single open file. */
async function captureObservation(path) {
  const { bytes, info } = await captureFile(path, 65_536, 'Invalid observation file');
  assert.equal(info.mode & 0o777n, 0o600n);
  assert.equal(info.nlink, 1n);
  return { bytes, dev: info.dev, ino: info.ino };
}

const observation = (mode, overrides = {}) => ({
  mode,
  sourceCommit: 'test-source-revision',
  workingTreeDirty: true,
  sourceFilesSha256: { 'tools/benchmark/apikey.mjs': 'test-source-digest' },
  report: {
    mode,
    record: {
      completedOperations: 50,
      schedulingDrops: 0,
      latencyMs: { samples: [1, 2, 3], p50: 2, p95: 3, p99: 3, max: 3 },
    },
  },
  providerCalls: { 'store.read': 165 },
  ...overrides,
});
async function withDirectory(run) {
  const directory = await mkdtemp(join(tmpdir(), 'arkeniva-apikey-observations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

test('Credential observations retain earlier and rejected raw profiles without a final acceptance report', async () => {
  await withDirectory(async (directory) => {
    await writeApiKeyObservation(directory, observation('BASELINE'), [], fingerprint);
    const rejected = observation('STANDARD', {
      report: {
        mode: 'STANDARD',
        record: {
          completedOperations: 49,
          schedulingDrops: 1,
          latencyMs: { samples: [4, 5], p50: 4, p95: 5, p99: 5, max: 5 },
        },
      },
    });
    let validationError;
    await assert.rejects(
      async () => {
        try {
          assert.equal(rejected.report.record.schedulingDrops, 0);
        } catch (error) {
          validationError = error;
          throw error;
        } finally {
          await writeApiKeyObservation(directory, rejected, [], fingerprint);
        }
      },
      (error) => error === validationError && error.code === 'ERR_ASSERTION',
    );
    const first = JSON.parse(await readFile(join(directory, 'baseline-observations.json'), 'utf8'));
    const last = JSON.parse(await readFile(join(directory, 'standard-observations.json'), 'utf8'));
    assert.equal(first.validation, 'UNVERIFIED');
    assert.equal(last.validation, 'UNVERIFIED');
    assert.equal(first.releaseGate, false);
    assert.equal(last.releaseGate, false);
    assert.deepEqual(first.report.record.latencyMs.samples, [1, 2, 3]);
    assert.equal(last.report.record.schedulingDrops, 1);
    assert.deepEqual(await readdir(directory), [
      'baseline-observations.json',
      'standard-observations.json',
    ]);
  });
});

test('Credential observation files are private, exclusive and isolated by the closed profile name', async () => {
  await withDirectory(async (directory) => {
    await writeApiKeyObservation(directory, observation('FRAMEWORK'), [], fingerprint);
    const path = join(directory, 'framework-observations.json'),
      original = await captureObservation(path);
    await assert.rejects(
      writeApiKeyObservation(directory, observation('FRAMEWORK'), [], fingerprint),
      {
        code: 'EEXIST',
      },
    );
    assert.deepEqual(await captureObservation(path), original);
    await assert.rejects(
      writeApiKeyObservation(directory, observation('../outside'), [], fingerprint),
    );
    assert.deepEqual(await readdir(directory), ['framework-observations.json']);
  });
});

test('A profile symlink cannot redirect a write or impersonate a private observation', async () => {
  await withDirectory(async (directory) => {
    const target = join(directory, 'baseline-observations.json');
    const alias = join(directory, 'framework-observations.json');
    await writeApiKeyObservation(directory, observation('BASELINE'), [], fingerprint);
    const original = await captureObservation(target);
    await symlink(target, alias);
    await assert.rejects(
      writeApiKeyObservation(directory, observation('FRAMEWORK'), [], fingerprint),
      { code: 'EEXIST' },
    );
    await assert.rejects(captureObservation(alias), /Invalid observation file/);
    assert.deepEqual(await captureObservation(target), original);
  });
});

test('Credential observations refuse raw secrets in report values or property names before creating a file', async () => {
  await withDirectory(async (directory) => {
    const secret = randomBytes(32).toString('base64url'),
      privateValues = [fingerprint(secret)];
    for (const report of [{ note: 'leaked ' + secret }, { [secret]: 1 }]) {
      await assert.rejects(
        writeApiKeyObservation(
          directory,
          observation('DETAILED', { report }),
          privateValues,
          fingerprint,
        ),
        /private material/,
      );
      assert.deepEqual(await readdir(directory), []);
    }
  });
});

test('Credential observations exclude comparison corpora and refuse fingerprints nested in report data', async () => {
  await withDirectory(async (directory) => {
    const secret = randomBytes(32).toString('base64url'),
      comparison = fingerprint(secret);
    await assert.rejects(
      writeApiKeyObservation(
        directory,
        observation('DETAILED', { report: { note: comparison } }),
        [comparison],
        fingerprint,
      ),
      /comparison fingerprints/,
    );
    assert.deepEqual(await readdir(directory), []);
    await writeApiKeyObservation(
      directory,
      observation('DETAILED', { fingerprints: [comparison], corpus: [secret] }),
      [comparison],
      fingerprint,
    );
    const value = await readFile(join(directory, 'detailed-observations.json'), 'utf8');
    assert.equal(value.includes(comparison), false);
    assert.equal(value.includes(secret), false);
    assert.equal(value.includes('fingerprints'), false);
    assert.equal(value.includes('corpus'), false);
  });
});

test('Private IPC copies match only within one credential profile and are cleared after import', () => {
  const parent = randomBytes(32),
    worker = Buffer.from(parent),
    identify = credentialIdentifier(parent),
    remote = credentialIdentifier(worker),
    other = credentialIdentifier(randomBytes(32)),
    value = randomBytes(32).toString('base64url');
  assert.ok(parent.every((byte) => byte === 0) && worker.every((byte) => byte === 0));
  assert.equal(identify(value), remote(value));
  assert.notEqual(identify(value), other(value));
  for (const invalid of [undefined, '', Buffer.alloc(31), Buffer.alloc(33)])
    assert.throws(() => credentialIdentifier(invalid), /Invalid comparison key/);
  const corpus = new Set();
  rememberSensitiveValues({ token: value }, corpus, remote);
  assert.ok(corpus.has(identify(value)));
  for (const item of [value, remote(value)]) {
    for (const record of [{ note: 'rejected ' + item }, { [item]: true }])
      assert.throws(
        () => privateCredentialJson({ status: 'FAIL', record }, corpus, identify),
        /private/,
      );
  }
  assert.throws(() => privateCredentialJson({}, corpus));
});

test('Direct inspection covers both credentials, embedded components and property names', () => {
  const id = randomUUID(),
    issued = randomBytes(32).toString('base64url'),
    submitted = (issued[0] === 'X' ? 'Y' : 'X') + issued.slice(1),
    wire = (proof) => 'ak1.' + id + '.' + proof,
    guard = credentialGuard(wire(issued), wire(submitted));
  const parts = ['issuer', 'owner', 'tenant', id, submitted];
  guard.verifyInput(parts);
  for (const invalid of [
    null,
    [],
    [...parts, 'extra'],
    parts.with(3, randomUUID()),
    parts.with(4, issued),
  ]) {
    assert.throws(() => guard.verifyInput(invalid), /differs from the selected profile/);
  }
  guard.inspect({ nested: [{ ok: true, description: '' }] });
  for (const value of [id, issued, submitted, wire(issued), wire(submitted)]) {
    for (const item of [{ note: 'before' + value + 'after' }, { [value]: true }]) {
      assert.throws(
        () => guard.inspect({ nested: [item] }),
        (error) => error.message.includes('private material') && !error.message.includes(value),
      );
    }
  }
  assert.throws(
    () =>
      guard.inspect({
        get field() {
          throw new Error('Unexpected getter');
        },
      }),
    /data properties/,
  );
  assert.throws(() => guard.inspect('a'.repeat(2097153)), /string too long/);
  assert.throws(() => credentialGuard(wire(issued), 'invalid'), /Invalid credential corpus/);
  assert.throws(
    () => credentialGuard(wire(issued), wire(submitted).replace(id, randomUUID())),
    /inconsistent IDs/,
  );
});

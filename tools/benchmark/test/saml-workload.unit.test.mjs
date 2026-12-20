// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm, access } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { samlConnection } from '../saml-workload.mjs';

test('SAML comparison rejects foreign signing bridges and ambiguous transport before reading signing material', () => {
  for (const endpoint of [
    'http://127.0.0.1:1/response',
    'https://foreign.invalid:1/response',
    'https://u:p@127.0.0.1:1/response',
    'https://127.0.0.1:1/response?bypass=true',
  ])
    assert.throws(() => samlConnection({ endpoint, caFile: '/owned/ca' }));
});

test(
  'Four actual SAML profiles verify SP and IdP signatures, correlated identities, replay and audience rejection',
  { timeout: 30000 },
  async () => {
    const requested = process.env.ARKENIVA_SAML_VERIFY_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-saml-verify-'))
          : undefined,
      directory = requested ?? temporary;
    const script = fileURLToPath(new URL('../saml.mjs', import.meta.url));
    try {
      if (requested !== undefined) {
        assert.ok(isAbsolute(requested));
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url))),
          retained = resolve(directory);
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      const output = join(directory, 'verify');
      await promisify(execFile)(process.execPath, [script, '--verify', output], {
        timeout: 25000,
        maxBuffer: 1048576,
      });
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.records.length, 4);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.doesNotMatch(
        encoded,
        /synthetic-account|untrusted-tenant-hint|private-session-index|127\.0\.0\.1|BEGIN PRIVATE KEY/,
      );
      assert.deepEqual(
        JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
        {
          actualVerifiedSignedRequests: 12,
          actualSignedResponses: 12,
          releaseGate: false,
        },
      );
      assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), false);
      for (const row of report.records) {
        assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
        assert.deepEqual(row.verification, {
          signedMetadataVerified: true,
          actualSpSignaturesVerifiedByIdp: 3,
          signedIdentityVerified: true,
          replayRejected: true,
          tamperingAndWrongAudienceRejected: true,
          tenantHintNotTrusted: true,
        });
        assert.deepEqual(row.records, []);
        assert.equal(row.resource, null);
        assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
        if (row.quality) assert.ok(row.quality.metricSeries > 0);
      }
      for (const mode of ['--smoke', '--full']) {
        const unsupported = join(directory, mode.slice(2));
        await assert.rejects(
          promisify(execFile)(process.execPath, [script, mode, unsupported], {
            timeout: 5000,
            env: { ...process.env, ARKENIVA_SAML_BENCHMARK_DISPOSABLE: '' },
          }),
        );
        await assert.rejects(access(unsupported), { code: 'ENOENT' });
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

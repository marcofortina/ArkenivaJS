// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { assertRawLatencySamples } from './raw-latency.mjs';

const script = fileURLToPath(new URL('../saml-acs.mjs', import.meta.url));
test('ACS rejects undeclared modes and non-disposable smoke before output allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-saml-acs-invalid-'));
  try {
    for (const [mode, output, disposable] of [
      ['--measure', join(directory, 'mode'), '1'],
      ['--smoke', join(directory, 'refused'), '0'],
      ['--verify', 'relative', '1'],
    ]) {
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, mode, output], {
          timeout: 5000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_SAML_BENCHMARK_DISPOSABLE: disposable },
        }),
      );
      if (isAbsolute(output)) await assert.rejects(stat(output), { code: 'ENOENT' });
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Refused existing ACS output directories receive no failure observation writes', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-saml-acs-existing-'));
  try {
    await assert.rejects(
      promisify(execFile)(process.execPath, [script, '--verify', directory], {
        timeout: 10000,
        maxBuffer: 65536,
      }),
    );
    await assert.rejects(stat(join(directory, 'protocol-failure-observations.json')), {
      code: 'ENOENT',
    });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

for (const mode of ['verify', 'smoke'])
  test(
    `Four SAML ACS ${mode} profiles retain verified responses and exact IdP counters`,
    { timeout: 1240000, skip: process.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE !== '1' },
    async () => {
      const requested = process.env.ARKENIVA_SAML_ACS_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'arkenivajs-saml-acs-'))
            : undefined,
        directory = requested ?? temporary;
      try {
        if (requested !== undefined) {
          assert.ok(isAbsolute(requested) && resolve(requested) === requested);
          const root = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
          assert.ok(directory !== root && !directory.startsWith(root + sep));
          await mkdir(directory, { mode: 0o700, recursive: true });
        }
        const output = join(directory, mode);
        await promisify(execFile)(process.execPath, [script, '--' + mode, output], {
          timeout: 1230000,
          maxBuffer: 1048576,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded),
          timed = mode === 'smoke';
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.timed, timed);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(report.collector.receivedBodies >= 2);
        assert.equal(report.records.length, 4);
        if (timed) {
          assert.equal(report.resourceProfile, 'sustained');
          assert.equal(report.profileTimeoutMs, 300000);
        }
        assert.doesNotMatch(
          encoded,
          /synthetic-account|untrusted-tenant-hint|private-session-index|SAMLResponse|SAMLRequest|RelayState|BEGIN PRIVATE KEY|127\.0\.0\.1/,
        );
        assert.deepEqual(
          JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
          {
            actualVerifiedSignedRequests: timed ? 492 : 12,
            actualSignedResponses: timed ? 492 : 12,
            releaseGate: false,
          },
        );
        for (const row of report.records) {
          for (const key of [
            'signedMetadataVerified',
            'signedIdentityVerified',
            'replayRejected',
            'tamperingAndWrongAudienceRejected',
            'tenantHintNotTrusted',
          ])
            assert.equal(row.verification[key], true);
          assert.equal(row.records.length, timed ? 1 : 0);
          if (!timed) {
            assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
            assert.equal(Object.hasOwn(row, 'completion'), false);
            continue;
          }
          checkCoordinatorResource(row.coordinatorResource);
          const record = row.records[0],
            value = row.completion;
          assert.equal(record.operation, 'signedPostResponseVerification');
          assert.equal(record.sampleCount, 100);
          assert.equal(record.warmupIterations, 20);
          assertRawLatencySamples(record);
          for (const key of [
            'preparedSignedResponses',
            'verifiedSignedResponses',
            'actualPreparationIdpRequests',
          ])
            assert.equal(value[key], 120);
          assert.equal(value.replayRejected, true);
          assert.equal(value.tenantHintNotTrusted, true);
          assert.equal(value.durableReplayStore, false);
          assert.ok(value.preparedResponseBytes > 0 && value.preparedResponseBytes <= 8388608);
          assert.ok(Number.isFinite(value.preparationElapsedMs) && value.preparationElapsedMs > 0);
          for (const key of [
            'retainedPrivateResponsesAfterCompletion',
            'retainedCorrelationIdentifiers',
            'activeCallbacks',
          ])
            assert.equal(value[key], 0);
          const tree = row.processTreeResource;
          assert.equal(tree.allChildrenWaited, true);
          assert.equal(tree.remainingOwnedProcesses, 0);
          assert.equal(tree.rssReadQuality.inaccessibleReads, 0);
          assert.equal(tree.descendantDiscoveryQuality.inaccessibleReads, 0);
          assert.equal(tree.descendantDiscoveryQuality.traversalLimitExceeded, false);
          assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
          if (row.quality)
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(row.quality[key], 0);
        }
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );

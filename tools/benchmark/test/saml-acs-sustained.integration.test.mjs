// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { samlFunctionalProbeRate } from '../saml-probe-policy.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

const operation = 'signedPostRoundTrip',
  script = fileURLToPath(new URL('../saml-acs.mjs', import.meta.url));

test('Malformed POST windows reject plans and disposable opt-outs before output allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-post-window-invalid-')),
    output = join(directory, 'reports'),
    args = [
      '--sustained-smoke',
      '--operation',
      operation,
      '--rate',
      '1',
      '--batch',
      '1',
      '--output',
      output,
    ];
  try {
    for (const [index, value] of [
      [2, 'unknown'],
      [4, '01'],
      [6, '2'],
      [8, 'relative'],
    ]) {
      const changed = [...args];
      changed[index] = value;
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, ...changed], {
          timeout: 5000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_SAML_BENCHMARK_DISPOSABLE: '1' },
        }),
      );
      await assert.rejects(stat(output), { code: 'ENOENT' });
    }
    await assert.rejects(
      promisify(execFile)(process.execPath, [script, ...args], {
        timeout: 5000,
        maxBuffer: 65536,
        env: { ...process.env, ARKENIVA_SAML_BENCHMARK_DISPOSABLE: '0' },
      }),
    );
    await assert.rejects(stat(output), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Existing POST window output directories receive no failure observation writes', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-post-window-existing-'));
  try {
    await assert.rejects(
      promisify(execFile)(
        process.execPath,
        [
          script,
          '--sustained-smoke',
          '--operation',
          operation,
          '--rate',
          '1',
          '--batch',
          '1',
          '--output',
          directory,
        ],
        {
          timeout: 10000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_SAML_BENCHMARK_DISPOSABLE: '1' },
        },
      ),
    );
    for (const name of [
      'report.json',
      'protocol-observation.json',
      'protocol-failure-observations.json',
    ])
      await assert.rejects(stat(join(directory, name)), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(
  'Actual offered POST exchanges retain checked phase and separate ACS observations',
  {
    timeout: 150000,
    skip: process.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE !== '1',
  },
  async () => {
    const rate = samlFunctionalProbeRate(process.env.ARKENIVA_SAML_WINDOW_TEST_RATE),
      requested = process.env.ARKENIVA_SAML_ACS_WINDOW_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-post-window-'))
          : undefined,
      directory = requested ?? temporary;
    try {
      if (requested !== undefined) {
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
        assert.ok(isAbsolute(directory) && resolve(directory) === directory);
        assert.ok(directory !== root && !directory.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700, recursive: true });
      }
      const output = join(directory, operation);
      await promisify(execFile)(
        process.execPath,
        [
          script,
          '--sustained-smoke',
          '--operation',
          operation,
          '--rate',
          String(rate),
          '--batch',
          '1',
          '--output',
          output,
        ],
        {
          timeout: 140000,
          maxBuffer: 1048576,
        },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.resourceProfile, 'sustained');
      assert.equal(report.profileTimeoutMs, 30000);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.equal(report.records.length, 4);
      assert.doesNotMatch(
        encoded,
        /synthetic-account|untrusted-tenant-hint|private-session-index|SAMLResponse|SAMLRequest|RelayState|BEGIN PRIVATE KEY|127\.0\.0\.1|_[a-f0-9]{32}/,
      );
      assert.deepEqual(
        JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
        {
          actualVerifiedSignedRequests: 4 * (3 + 3 * rate),
          actualSignedResponses: 4 * (3 + 3 * rate),
          releaseGate: false,
        },
      );
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        for (const name of [
          'signedMetadataVerified',
          'signedIdentityVerified',
          'replayRejected',
          'tamperingAndWrongAudienceRejected',
          'tenantHintNotTrusted',
        ])
          assert.equal(row.verification[name], true);
        const value = row.completion;
        for (const name of [
          'verifiedSignedExchanges',
          'checkedSignedExchanges',
          'actualOfferedIdpRequests',
        ])
          assert.equal(value[name], 3 * rate);
        for (const name of [
          'retainedPrivateResponsesAfterCompletion',
          'retainedCorrelationIdentifiers',
          'activeCallbacks',
        ])
          assert.equal(value[name], 0);
        assert.equal(value.replayRejected, true);
        assert.equal(value.tenantHintNotTrusted, true);
        assert.equal(value.durableReplayStore, false);
        assert.equal(value.maximumPendingPrivateResponses, 1);
        assert.equal(value.privateCorrelationCapacity, 4800);
        assert.equal(value.acsVerificationLatencyMs.sampleCount, 2 * rate);
        assert.equal(value.acsVerificationLatencyMs.warmupSampleCount, rate);
        assert.equal(value.acsVerificationLatencyMs.raw.length, 2 * rate);
        assert.equal(row.records.length, 1);
        const record = row.records[0];
        assert.equal(record.operation, operation);
        assert.equal(record.helperCalls, 2 * rate);
        assert.equal(record.warmupHelperCalls, rate);
        qualifyPureBatchOffers(record.loadProfile, { rate, batchSize: 1, seconds: 2 });
        for (const [index, elapsedMs] of value.acsVerificationLatencyMs.raw.entries())
          assert.ok(
            Number.isFinite(elapsedMs) &&
              elapsedMs >= 0 &&
              elapsedMs <= record.loadProfile.innerBatchObservations[index].innerElapsedMs,
          );
        const tree = row.processTreeResource;
        assert.equal(tree.allChildrenWaited, true);
        assert.equal(tree.remainingOwnedProcesses, 0);
        assert.equal(tree.rssReadQuality.inaccessibleReads, 0);
        assert.equal(tree.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(tree.descendantDiscoveryQuality.traversalLimitExceeded, false);
        const lifecycle = JSON.parse(
          await readFile(
            join(output, row.mode.toLowerCase(), 'lifecycle-observations.json'),
            'utf8',
          ),
        );
        assert.equal(lifecycle.validation, 'UNVERIFIED');
        assert.equal(lifecycle.workerReportedOk, true);
        assert.equal(lifecycle.releaseGate, false);
        assert.deepEqual(lifecycle.resource, tree);
        for (const [phase, seconds] of [
          ['warmup', 1],
          ['steady', 2],
        ]) {
          const checkpoint = JSON.parse(
            await readFile(
              join(output, row.mode.toLowerCase(), phase + '-observations.json'),
              'utf8',
            ),
          );
          assert.equal(checkpoint.validation, 'UNVERIFIED');
          assert.equal(checkpoint.releaseGate, false);
          qualifyPureBatchOffers(checkpoint.load, { rate, batchSize: 1, seconds });
        }
        if (row.quality)
          for (const key of [
            'droppedSpans',
            'pendingSpans',
            'exportFailures',
            'droppedMetrics',
            'activeSpans',
          ])
            assert.equal(row.quality[key], 0);
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

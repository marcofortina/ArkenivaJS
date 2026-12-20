// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { ldapFunctionalProbeRate } from '../ldap-probe-policy.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { requireLdapProcessTreeResource } from '../ldap-workload.mjs';

const operation = 'resolveNestedGroups',
  script = fileURLToPath(new URL('../ldap-groups.mjs', import.meta.url));
test('Malformed group windows refuse fixture access and output allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-group-window-invalid-')),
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
          env: {
            ...process.env,
            ARKENIVA_LDAP_FIXTURE: '/unused-owned-fixture',
            ARKENIVA_LDAP_BENCHMARK_DISPOSABLE: '1',
          },
        }),
      );
      await assert.rejects(stat(output), { code: 'ENOENT' });
    }
    await assert.rejects(
      promisify(execFile)(process.execPath, [script, ...args], {
        timeout: 5000,
        maxBuffer: 65536,
        env: {
          ...process.env,
          ARKENIVA_LDAP_FIXTURE: '/unused-owned-fixture',
          ARKENIVA_LDAP_BENCHMARK_DISPOSABLE: '0',
        },
      }),
    );
    await assert.rejects(stat(output), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(
  'Actual fixed-offer group windows preserve every selected traversal and phase checkpoint',
  {
    timeout: 90000,
    skip:
      !process.env.ARKENIVA_LDAP_FIXTURE || process.env.ARKENIVA_LDAP_BENCHMARK_DISPOSABLE !== '1',
  },
  async () => {
    const rate = ldapFunctionalProbeRate(process.env.ARKENIVA_LDAP_WINDOW_TEST_RATE),
      requested = process.env.ARKENIVA_LDAP_GROUPS_WINDOW_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-group-window-'))
          : undefined,
      output = join(requested ?? temporary, operation);
    try {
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
          timeout: 80000,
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
      assert.equal(report.records.length, 4);
      assert.doesNotMatch(encoded, /alice|company|engineering|BEGIN PRIVATE KEY/);
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        requireLdapProcessTreeResource(row.processTreeResource);
        assert.equal(row.completion.checkedOfferedGroupResults, 3 * rate);
        assert.equal(row.completion.actualGroupCallbacks, 3 * rate);
        assert.equal(row.completion.independentlyCheckedGroupResults, 3 * rate);
        assert.equal(row.completion.fixtureGroupDepth, 2);
        assert.equal(row.completion.groupsPerCallback, 2);
        assert.equal(row.completion.independentFinalReadbacks, 1);
        assert.equal(row.completion.retainedPrivateResultsAfterCompletion, 0);
        assert.equal(row.completion.numericObservationLimit, 4800);
        assert.equal(row.completion.nativeSearchCountMeasured, false);
        const lifecycle = JSON.parse(
          await readFile(
            join(output, row.mode.toLowerCase(), 'lifecycle-observations.json'),
            'utf8',
          ),
        );
        assert.equal(lifecycle.validation, 'UNVERIFIED');
        assert.equal(lifecycle.workerReportedOk, true);
        assert.equal(lifecycle.releaseGate, false);
        assert.deepEqual(lifecycle.resource, row.processTreeResource);
        assert.equal(row.records.length, 1);
        const record = row.records[0];
        assert.equal(record.operation, operation);
        assert.equal(record.helperCalls, 2 * rate);
        assert.equal(record.warmupHelperCalls, rate);
        qualifyPureBatchOffers(record.loadProfile, { rate, batchSize: 1, seconds: 2 });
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
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

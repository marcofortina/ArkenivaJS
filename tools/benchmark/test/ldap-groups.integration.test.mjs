// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { requireLdapProcessTreeResource } from '../ldap-workload.mjs';

const script = fileURLToPath(new URL('../ldap-groups.mjs', import.meta.url)),
  live = Boolean(process.env.ARKENIVA_LDAP_FIXTURE);
for (const mode of ['verify', 'smoke'])
  test(
    `Real LDAPS ${mode} resolves nested cyclic groups in four checked profiles`,
    {
      timeout: 520000,
      skip: !live || process.env.ARKENIVA_LDAP_BENCHMARK_DISPOSABLE !== '1',
    },
    async () => {
      const requested = process.env.ARKENIVA_LDAP_GROUPS_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'arkenivajs-ldap-groups-'))
            : undefined,
        directory = requested ?? temporary;
      try {
        if (requested !== undefined) {
          assert.ok(isAbsolute(directory) && resolve(directory) === directory);
          const root = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
          assert.ok(directory !== root && !directory.startsWith(root + sep));
          await mkdir(directory, { mode: 0o700, recursive: true });
        }
        const output = join(directory, mode);
        await promisify(execFile)(process.execPath, [script, '--' + mode, output], {
          timeout: 510000,
          maxBuffer: 1048576,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded),
          timed = mode === 'smoke',
          metadata = JSON.parse(await readFile(process.env.ARKENIVA_LDAP_FIXTURE, 'utf8'));
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.timed, timed);
        assert.equal(report.records.length, 4);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(report.collector.receivedBodies >= 2);
        for (const key of [
          'bindDn',
          'bindPassword',
          'userPassword',
          'baseDn',
          'groupBaseDn',
          'caPem',
        ])
          assert.equal(encoded.includes(metadata[key]), false);
        assert.doesNotMatch(encoded, /alice|company|engineering|BEGIN PRIVATE KEY/);
        for (const row of report.records) {
          assert.deepEqual(row.verification, {
            realNestedGroupsVerified: true,
            cyclicMembershipDeduplicated: true,
            foreignFilterDataRejected: true,
            fixtureGroupDepth: 2,
          });
          const completion = row.completion;
          assert.equal(completion.actualGroupCallbacks, timed ? 120 : 0);
          assert.equal(completion.independentlyCheckedGroupResults, timed ? 120 : 0);
          assert.equal(completion.fixtureGroupDepth, 2);
          assert.equal(completion.groupsPerCallback, 2);
          assert.equal(completion.independentFinalReadbacks, 1);
          assert.equal(completion.retainedPrivateProjectionsAfterCompletion, 0);
          assert.equal(completion.activeCallbacks, 0);
          assert.equal(completion.nativeSearchCountMeasured, false);
          assert.equal(row.records.length, timed ? 1 : 0);
          if (timed) {
            checkCoordinatorResource(row.coordinatorResource);
            requireLdapProcessTreeResource(row.processTreeResource);
            assert.equal(row.records[0].operation, 'resolveNestedGroups');
            assert.equal(row.records[0].sampleCount, 100);
            assert.equal(row.records[0].warmupIterations, 20);
            assertRawLatencySamples(row.records[0]);
          } else assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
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

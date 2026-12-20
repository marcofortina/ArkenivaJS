// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runPureComparison } from './pure-comparison.mjs';
import { ldapSettings, requireLdapProcessTreeResource } from './ldap-workload.mjs';

const args = process.argv.slice(2);
assert.ok(args.length === 2 && ['--verify', '--smoke'].includes(args[0]));
const timed = args[0] === '--smoke';
assert.ok(!timed || process.env.ARKENIVA_LDAP_BENCHMARK_DISPOSABLE === '1');
assert.ok(process.env.ARKENIVA_LDAP_FIXTURE);
const metadata = JSON.parse(await readFile(process.env.ARKENIVA_LDAP_FIXTURE, 'utf8')),
  fixture = {
    url: process.env.ARKENIVA_LDAP_COMPARISON_URL ?? 'ldaps://127.0.0.1:16389',
    ...Object.fromEntries(
      ['bindDn', 'bindPassword', 'userPassword', 'baseDn', 'groupBaseDn', 'caPem'].map((name) => [
        name,
        metadata[name],
      ]),
    ),
  };
assert.ok(Object.values(fixture).every((value) => typeof value === 'string' && value.length > 0));
ldapSettings(fixture);
await runPureComparison(
  {
    scenarioId: 'ldap-native-nested-group-resolution',
    fixture,
    worker: new URL('./ldap-groups-worker.mjs', import.meta.url),
    privacyValues: [...Object.values(fixture), 'alice', 'company', 'engineering'],
    privacyField: 'inputOccurrences',
    observeCoordinatorResources: timed,
    superviseProcessTree: true,
    ...(timed ? { profileTimeoutMs: 120000 } : {}),
    verifyCompletion(rows) {
      for (const row of rows) {
        assert.equal(row.completion.actualGroupCallbacks, timed ? 120 : 0);
        assert.equal(row.completion.independentFinalReadbacks, 1);
        assert.equal(row.completion.retainedPrivateProjectionsAfterCompletion, 0);
        if (timed) requireLdapProcessTreeResource(row.processTreeResource);
      }
    },
    inputs: {
      nativeBackend: 'ldapts@9.2.0 with verified TLS and fresh authenticated clients',
      fixtureGroupDepth: 2,
      expectedGroupsPerCall: 2,
      cyclicMembership: true,
      measuredSamplesPerProfile: timed ? 100 : 0,
      warmupCallbacksPerProfile: timed ? 20 : 0,
      samplingSupported: true,
    },
    observationCoverage:
      'Every callback awaits a real verified LDAPS service bind and bounded nested group traversal over the fixed two-level cyclic directory. Independently compare every projected group result and perform a fresh native final readback. Keep group DNs, identities, names and credentials private. Record exactly100 latency samples excluding20 warmups per isolated profile; retain separate coordinator and supervised worker resources.',
    limitations:
      'Fixed two-group topology and sequential closed-loop calls. Depth describes the checked fixture topology, not a measured native search counter. The direct SDK reference uses bounded equality filters and fresh verified TLS clients but omits full public hostile-input capture, native child-process isolation, IPC and lifecycle policy. External OpenLDAP server resources are excluded. STANDARD/DETAILED diagnostic sampling1; no matched open-loop load, AD staging, STARTTLS measurement, calibrated policy overhead, repeated campaign, one-hour soak or release acceptance claim.',
  },
  args,
);

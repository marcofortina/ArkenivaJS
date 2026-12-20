// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runPureComparison } from './pure-comparison.mjs';
import { ldapSettings, requireLdapProcessTreeResource } from './ldap-workload.mjs';
import { ldapGroupWindowOperations } from './ldap-groups-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, ldapGroupWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'LDAP group offers require one complete traversal');
assert.ok(checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])));
const timed = args[0] === '--smoke' || checkedWindow;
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
const privateFixtureValues = Object.values(fixture);
if (checkedWindow) fixture.checkedWindow = true;
await runPureComparison(
  {
    scenarioId: 'ldap-native-nested-group-resolution',
    fixture,
    worker: new URL('./ldap-groups-worker.mjs', import.meta.url),
    privacyValues: [...privateFixtureValues, 'alice', 'company', 'engineering'],
    privacyField: 'inputOccurrences',
    observeCoordinatorResources: timed,
    superviseProcessTree: true,
    sustainedOperations: ldapGroupWindowOperations,
    ...(checkedWindow
      ? { resourceProfile: 'sustained', profileTimeoutMs: plan.measured ? 300000 : 30000 }
      : timed
        ? { profileTimeoutMs: 120000 }
        : {}),
    verifyCompletion(rows) {
      for (const row of rows) {
        assert.equal(
          row.completion.actualGroupCallbacks,
          checkedWindow ? plan.rate * (plan.warmupSeconds + plan.steadySeconds) : timed ? 120 : 0,
        );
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
      measuredSamplesPerProfile: checkedWindow ? plan.rate * plan.steadySeconds : timed ? 100 : 0,
      warmupCallbacksPerProfile: checkedWindow ? plan.rate * plan.warmupSeconds : timed ? 20 : 0,
      samplingSupported: true,
    },
    observationCoverage: checkedWindow
      ? 'Every fixed offer awaits a real verified LDAPS service bind and a complete bounded traversal of the fixed two-level cyclic directory. Independently check every projected group result, validate every returned offer and perform a fresh native final readback. Retain numeric phase observations and separate coordinator/descendant resources; private DNs and projections are cleared on all exits. STANDARD/DETAILED sampling is .1/1.'
      : 'Every callback awaits a real verified LDAPS service bind and bounded nested group traversal over the fixed two-level cyclic directory. Independently compare every projected group result and perform a fresh native final readback. Keep group DNs, identities, names and credentials private. Record exactly100 latency samples excluding20 warmups per isolated profile; retain separate coordinator and supervised worker resources.',
    limitations:
      'Fixed two-group topology; directory depth is checked fixture topology, not a measured native search counter. The direct SDK reference uses bounded equality filters and fresh verified TLS clients but omits full public hostile-input capture, native child-process isolation, IPC and lifecycle policy. External OpenLDAP server resources are excluded. Legacy STANDARD/DETAILED sampling1; checked windows use .1/1. No equivalent-policy overhead, AD staging, STARTTLS timing, group-scale capacity, calibrated performance, repeated campaign, one-hour soak or release acceptance claim.',
  },
  args,
);

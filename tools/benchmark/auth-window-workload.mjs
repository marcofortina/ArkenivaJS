// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

export const authWindowOperations = Object.freeze(['verifyBearer']);

/** Check each actual verified identity and tenant without retaining bearer results. */
export function authWindowWorkload(
  service,
  fixture,
  { maxCalls = 4800, requirePublicProvenance = true } = {},
) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  assert.equal(typeof requirePublicProvenance, 'boolean');
  if (requirePublicProvenance)
    assert.equal(
      typeof service.isVerifiedTenant,
      'function',
      'Public tenant provenance is required',
    );
  let selected = false,
    calls = 0,
    checked = 0,
    provenanceChecks = 0,
    completed = false;
  const publicProvenance = requirePublicProvenance;
  return {
    workload: {
      async verifyBearer() {
        assert.equal(completed, false);
        assert.equal(selected, true);
        assert.ok(calls < maxCalls, 'The selected bearer window capacity is exceeded');
        calls++;
        return service.verifyBearer('Bearer ' + fixture.token);
      },
    },
    validate(operation) {
      assert.equal(operation, 'verifyBearer');
      selected = true;
      return (identity) => {
        assert.equal(completed, false);
        assert.ok(checked < calls);
        assert.equal(identity.issuer, fixture.issuer);
        assert.equal(identity.subject, 'synthetic-user');
        assert.deepEqual([...identity.audience], [fixture.audience]);
        assert.deepEqual([...identity.scopes], [fixture.scope]);
        service.requireScope(identity, fixture.scope);
        const tenant = service.tenantFrom(identity);
        assert.equal(tenant.tenantId, fixture.tenant);
        assert.equal(tenant.identity, identity);
        if (publicProvenance) {
          assert.equal(service.isVerifiedTenant(tenant), true);
          provenanceChecks++;
        }
        checked++;
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      assert.equal(records.length, 1);
      const record = records[0],
        expected = record.helperCalls + record.warmupHelperCalls;
      assert.equal(record.operation, 'verifyBearer');
      for (const count of [record.helperCalls, record.warmupHelperCalls])
        assert.ok(Number.isSafeInteger(count) && count > 0);
      assert.ok(expected <= maxCalls);
      assert.equal(calls, expected);
      assert.equal(checked, expected);
      const counts = service.stats();
      assert.equal(counts.verified, 1 + expected);
      assert.equal(counts.rejected, fixture.invalidTokens.length);
      assert.equal(counts.observerFailures, 0);
      assert.equal(provenanceChecks, publicProvenance ? expected : 0);
      return {
        actualSuccessfulVerifications: counts.verified,
        actualRejectedVerifications: counts.rejected,
        observerFailures: 0,
        actualCheckedVerifications: checked,
        actualScopeChecks: checked,
        actualTenantResolutions: checked,
        publicTenantProvenanceChecks: provenanceChecks,
        retainedIdentityResultsAfterCompletion: 0,
        numericObservationLimit: maxCalls,
      };
    },
  };
}

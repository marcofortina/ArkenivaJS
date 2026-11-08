// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { access } from 'node:fs/promises';
import { italianSpidSamlPlan, spidSamlReportQualification } from '../italian-spid-saml-policy.mjs';
import { createItalianSpidSamlFixture } from '../italian-spid-saml-fixture.mjs';
import { italianEidPorts } from '../italian-eid-workload.mjs';
import {
  nativeItalianSpidSaml,
  bindItalianSpidSaml,
  verifyItalianSpidSaml,
} from '../italian-spid-saml-workload.mjs';

test('RPC metadata XML strings and counter objects preserve their JSON response types', async () => {
  const authority = await createItalianSpidSamlFixture(),
    ports = await italianEidPorts(authority.fixture, 'FRAMEWORK');
  try {
    const statement = await ports.call('providerConfiguration');
    assert.equal(typeof statement, 'string');
    assert.ok(statement.includes('entityID="' + authority.fixture.provider + '"'));
    const counters = await ports.call('counts');
    assert.equal(typeof counters, 'object');
    assert.equal(counters.signedRedirects, 0);
  } finally {
    ports.close();
    await authority.close();
  }
});

test('SPID SAML admission preserves explicit runner metadata, bounded common load and normative sustained timing', () => {
  const args = [
    '--measure',
    '--output',
    '/private/evidence',
    '--environment',
    '/private/runner.json',
    '--rates',
  ];
  assert.deepEqual(italianSpidSamlPlan([...args, '1,2,4']).profile, {
    warmupSeconds: 60,
    measuredSeconds: 180,
  });
  for (const rates of ['', '0', '11', '2,1', '1,1'])
    assert.throws(() => italianSpidSamlPlan([...args, rates]));
  assert.throws(() =>
    italianSpidSamlPlan([
      '--verify',
      '--output',
      'relative',
      '--environment',
      '/private/runner.json',
    ]),
  );
  assert.throws(() => italianSpidSamlPlan(['--verify', '--output', '/private/evidence']));
});

test(
  'Actual native SPID SAML signs Redirect, verifies double-signed POST and refuses callback replay',
  { timeout: 30000 },
  async () => {
    const authority = await createItalianSpidSamlFixture();
    let service, unbind;
    try {
      service = await nativeItalianSpidSaml(authority.fixture);
      unbind = await bindItalianSpidSaml(service, authority.fixture, 'BASELINE');
      const verified = await verifyItalianSpidSaml(service);
      assert.equal(verified.oneUseCallback, true);
      assert.equal(verified.canonicalFrameworkIdentity, false);
      assert.equal(verified.policyEquivalentBaseline, false);
      const counts = authority.observations();
      assert.equal(counts.signedRedirects, 1);
      assert.equal(counts.issuedResponses, 1);
      assert.equal(counts.canonicalTokens, 0);
      assert.equal(counts.providerFailures, 0);
    } finally {
      unbind?.();
      service?.close();
      await authority.close();
    }
    await assert.rejects(access(authority.fixture.caFile), { code: 'ENOENT' });
  },
);

for (const control of ['tamper', 'wrongAudience'])
  test(
    `Actual native SPID SAML rejects ${control} signed response without canonical mapping`,
    { timeout: 30000 },
    async () => {
      const authority = await createItalianSpidSamlFixture();
      let service, unbind;
      try {
        authority.control[control] = true;
        service = await nativeItalianSpidSaml(authority.fixture);
        unbind = await bindItalianSpidSaml(service, authority.fixture, 'BASELINE');
        await assert.rejects(verifyItalianSpidSaml(service));
        assert.equal(authority.observations().signedRedirects, 1);
        assert.equal(authority.observations().issuedResponses, 1);
        assert.equal(authority.observations().canonicalTokens, 0);
      } finally {
        unbind?.();
        service?.close();
        await authority.close();
      }
    },
  );

test(
  'Owned SAML state refuses foreign namespaces, unknown credentials and cross-profile native state',
  { timeout: 30000 },
  async () => {
    const authority = await createItalianSpidSamlFixture(),
      ports = await italianEidPorts(authority.fixture, 'FRAMEWORK');
    try {
      await assert.rejects(ports.call('read', ['foreign', 'a'.repeat(64)]));
      assert.equal(
        await ports.call('read', ['saml:' + 'a'.repeat(64) + ':requests', 'r_' + 'a'.repeat(40)]),
        null,
      );
      await assert.rejects(
        ports.call('read', ['saml:' + 'b'.repeat(64) + ':requests', 'r_' + 'a'.repeat(40)]),
      );
      const foreignPorts = await italianEidPorts(
        { ...authority.fixture, bearer: 'foreign' },
        'FRAMEWORK',
      );
      try {
        await assert.rejects(foreignPorts.call('secret', ['signing']));
      } finally {
        foreignPorts.close();
      }
      assert.equal(authority.observations().canonicalTokens, 0);
    } finally {
      ports.close();
      await authority.close();
    }
  },
);

test('SAML qualification preserves declared long measurement without promoting verify, smoke or calibration', () => {
  for (const kind of ['verify', 'smoke', 'measure']) {
    for (const timed of [false, true]) {
      const value = spidSamlReportQualification(kind, timed);
      assert.equal(value.measured, kind === 'measure');
      assert.equal(
        value.classification,
        kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      );
      assert.equal(value.timed, timed);
      assert.equal(value.releaseGate, false);
    }
  }
  assert.throws(() => spidSamlReportQualification('other'));
  assert.throws(() => spidSamlReportQualification('smoke', { resource: true }));
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { italianEidArguments } from '../italian-eid.mjs';
import { createItalianEidFixture } from '../italian-eid-fixture.mjs';
import { italianEidPorts } from '../italian-eid-workload.mjs';
import { readFile, access } from 'node:fs/promises';
import { request } from 'node:https';
import { decodeJwt } from 'jose';

test('RPC metadata strings and counter objects preserve their JSON response types', async () => {
  const authority = await createItalianEidFixture('spid'),
    ports = await italianEidPorts(authority.fixture, 'FRAMEWORK');
  try {
    const statement = await ports.call('providerConfiguration');
    assert.equal(typeof statement, 'string');
    assert.equal(decodeJwt(statement).iss, authority.fixture.provider);
    const counters = await ports.call('counts');
    assert.equal(typeof counters, 'object');
    assert.equal(counters.signedRequests, 0);
  } finally {
    ports.close();
    await authority.close();
  }
});

test('Italian eID command capture rejects unsupported protocols and relative evidence before fixture allocation', async () => {
  for (const args of [
    [],
    ['--verify', 'cie-saml', '/private/evidence'],
    ['--verify', 'spid-oidc', 'relative'],
    ['--other', 'cie-oidc', '/private/evidence'],
  ])
    assert.throws(() => italianEidArguments(args));
  assert.deepEqual(italianEidArguments(['--verify', 'cie-oidc', '/private/evidence']), {
    operation: '--verify',
    system: 'cie',
    directory: '/private/evidence',
  });
  await assert.rejects(createItalianEidFixture('unknown'));
});

test(
  'Real eID provider requires verified TLS, owner credentials and exact state namespaces and retires owned keys',
  { timeout: 15000 },
  async () => {
    const before = process.env.NODE_EXTRA_CA_CERTS,
      authority = await createItalianEidFixture('spid');
    const ports = await italianEidPorts(authority.fixture, 'FRAMEWORK');
    try {
      for (const [fixture, method, args] of [
        [{ ...authority.fixture, bearer: 'foreign' }, 'secret', ['signing']],
        [authority.fixture, 'secret', ['unregistered-key']],
        [authority.fixture, 'read', ['foreign.namespace', 'a'.repeat(64)]],
      ]) {
        const denied = await italianEidPorts(fixture, 'FRAMEWORK');
        try {
          await assert.rejects(denied.call(method, args));
        } finally {
          denied.close();
        }
      }
      const ca = await readFile(authority.fixture.caFile);
      const refused = (options) =>
        new Promise((resolve, reject) => {
          const child = request(authority.fixture.endpoint, options, (response) => {
            response.resume();
            reject(new Error('A refused TLS request reached HTTP'));
          });
          child.once('error', resolve);
          child.end();
        });
      assert.equal(
        (await refused({ ca, servername: 'wrong.invalid' })).code,
        'ERR_TLS_CERT_ALTNAME_INVALID',
      );
      assert.ok(
        ['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN'].includes(
          (await refused({})).code,
        ),
      );
      assert.equal(authority.observations().tokenRequests, 0);
      assert.equal(authority.observations().signedRequests, 0);
      assert.equal(process.env.NODE_EXTRA_CA_CERTS, before);
      assert.equal((await ports.call('counts')).secretReads, 0);
    } finally {
      ports.close();
      await authority.close();
    }
    await assert.rejects(access(authority.fixture.caFile), { code: 'ENOENT' });
  },
);

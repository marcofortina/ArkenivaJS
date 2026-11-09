// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { capture, operation } from '../../packages/grpc/dist/settings.js';

const settings = () => ({
  services: [
    {
      name: 'Inventory',
      descriptorFile: '/trusted/inventory.proto',
      listener: { host: '127.0.0.1', port: 0, tlsProfile: 'primary' },
      allowedMethods: ['ReadStock'],
      maxMessageBytes: 4096,
    },
  ],
  tlsProfiles: {
    primary: { trustRootsRef: 'roots', certRef: 'certificate', keyRef: 'material' },
    alternate: { trustRootsRef: 'other-roots', certRef: 'other-cert', keyRef: 'other-material' },
  },
  handlers: {},
  authority: {
    async require() {
      throw new Error('No request is authorized by this configuration fixture');
    },
  },
  policy: { maxConcurrent: 4, timeoutMs: 3000 },
});

test('gRPC metadata accepts exact limits and rejects excess without truncation', () => {
  const metadata = Object.fromEntries(Array.from({ length: 128 }, (_, i) => ['entry' + i, 'v']));
  assert.equal(Object.keys(operation({ metadata }, 3000).metadata).length, 128);
  assert.throws(() => operation({ metadata: { ...metadata, extra: 'v' } }, 3000), {
    code: 'EK_CONFIG_INVALID',
  });
  const value = 'a'.repeat(16380);
  assert.equal(operation({ metadata: { name: value } }, 3000).metadata.name, value);
  assert.throws(() => operation({ metadata: { name: value + 'a' } }, 3000), {
    code: 'EK_CONFIG_INVALID',
  });
  for (const metadata of [{ name: 1 }, { name: '\u007f' }, { 'bad key': 'v' }])
    assert.throws(() => operation({ metadata }, 3000), { code: 'EK_CONFIG_INVALID' });
});

test('gRPC shared listeners require identical explicit TLS profiles', () => {
  const input = settings();
  const second = { ...input.services[0], name: 'Orders' };
  const accepted = capture({ ...input, services: [...input.services, second] });
  assert.equal(accepted.services.length, 2);
  assert.equal(accepted.services[0].listener.port, 0);
  assert.equal(accepted.services[0].tlsProfile, undefined);
  assert.throws(
    () =>
      capture({
        ...input,
        services: [
          ...input.services,
          { ...second, listener: { ...second.listener, tlsProfile: 'alternate' } },
        ],
      }),
    { code: 'EK_CONFIG_INVALID' },
  );
});

test('gRPC rejects ambiguous method lists and invalid authority declarations', () => {
  const input = settings();
  for (const allowedMethods of [[], ['ReadStock', 'ReadStock'], Array(129).fill('ReadStock')])
    assert.throws(
      () => capture({ ...input, services: [{ ...input.services[0], allowedMethods }] }),
      { code: 'EK_CONFIG_INVALID' },
    );
  for (const authority of [null, {}, { require: 1 }, { ...input.authority, usage: 'unknown' }])
    assert.throws(() => capture({ ...input, authority }), { code: 'EK_CONFIG_INVALID' });
});

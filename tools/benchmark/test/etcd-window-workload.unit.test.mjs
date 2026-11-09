// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { etcdWindowWorkload } from '../etcd-window-workload.mjs';
import { etcdConnection, verifyEtcdCasReadback, closeEtcdWorkload } from '../etcd-workload.mjs';

const fixture = {
  url:
    'https://localhost:12379/?sslca=/owned/ca&sslcert=/owned/cert&sslkey=/owned/key&prefix=/arkeniva_test_' +
    'a'.repeat(24) +
    '/',
  namespace: 'comparison_' + 'b'.repeat(32) + '/',
  checkedWindow: true,
};
// Policy-model timings only; real acknowledgments/revisions are verified separately.
const records = [
  {
    operation: 'casCreate',
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
  },
];
function model() {
  const keys = new Map();
  return {
    keys,
    service: {
      async compareAndSwap(input) {
        assert.equal(input.expectedRevision, 0n);
        if (keys.has(input.key)) return false;
        keys.set(input.key, Uint8Array.from(input.value));
        return true;
      },
    },
  };
}

test('Etcd window admission rejects invalid capacity before requiring a service and bounds model acknowledgments', async () => {
  for (const maxCalls of [0, 4801, 1.5, NaN])
    assert.throws(() => etcdWindowWorkload({}, fixture, { maxCalls }));
  const f = model(),
    window = etcdWindowWorkload(f.service, fixture, { maxCalls: 3 }),
    check = window.validate('casCreate');
  assert.throws(() => window.validate('foreign'));
  for (let i = 0; i < 3; i++) check(await window.workload.casCreate());
  await assert.rejects(window.workload.casCreate());
  const result = await window.complete(records);
  assert.equal(result.checkedCasCreates, 3);
  assert.equal(result.acknowledgedCreates, 3);
  assert.equal(result.staleCasRejections, 1);
  assert.equal(result.retainedOwnedKeys, 3);
  assert.equal(result.activeCallbacks, 0);
  assert.equal(f.keys.size, 3);
  await assert.rejects(window.workload.casCreate());
  closeEtcdWorkload(f.service);
});

test('Etcd windows reject unvalidated results, malformed counts and late acknowledged model callbacks', async () => {
  for (const kind of ['unchecked', 'malformed']) {
    const f = model(),
      window = etcdWindowWorkload(f.service, fixture),
      check = window.validate('casCreate');
    for (let i = 0; i < 3; i++) {
      const result = await window.workload.casCreate();
      if (kind !== 'unchecked') check(result);
    }
    await assert.rejects(
      window.complete(kind === 'malformed' ? [{ ...records[0], sampleCount: 999 }] : records),
    );
    await assert.rejects(window.workload.casCreate());
    closeEtcdWorkload(f.service);
  }
  const f = model(),
    original = f.service.compareAndSwap.bind(f.service);
  let release, enter;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      enter = done;
    });
  f.service.compareAndSwap = async (input) => {
    const result = await original(input);
    enter();
    await gate;
    return result;
  };
  const window = etcdWindowWorkload(f.service, fixture);
  window.validate('casCreate');
  const pending = window.workload.casCreate();
  try {
    await ready;
    await assert.rejects(window.workload.casCreate());
    await assert.rejects(window.complete(records));
  } finally {
    release();
    await assert.rejects(pending);
    closeEtcdWorkload(f.service);
  }
  assert.equal(f.keys.size, 1);
});

test('Checked etcd readback models preserve bounded complete ranges and bigint revision order at 4800 keys', async () => {
  const { prefix, physical } = etcdConnection(fixture),
    rows = Array.from({ length: 4800 }, (_, index) => ({
      key: Buffer.from(physical + 'sample-cas/' + String(index).padStart(3, '0')),
      value: Buffer.from([0, 255, 128, index % 256]),
      version: '1',
      mod_revision: (9007199254740993n + BigInt(index)).toString(),
    })).reverse();
  let calls = 0,
    response = { kvs: rows, more: false };
  const observer = {
    getAll() {
      calls++;
      return {
        prefix(value) {
          assert.equal(value, physical);
          return this;
        },
        limit(value) {
          assert.equal(value, 4801);
          return this;
        },
        async exec() {
          return response;
        },
      };
    },
  };
  const result = await verifyEtcdCasReadback(observer, fixture, 4800);
  assert.equal(result.independentlyVerifiedKeys, 4800);
  assert.ok(result.observedKeyAndValueBytes <= 524288);
  assert.equal(result.valueBytes, 19200);
  for (const more of [true]) {
    response = { kvs: rows, more };
    await assert.rejects(verifyEtcdCasReadback(observer, fixture, 4800));
  }
  response = { kvs: [...rows.slice(1), rows[1]], more: false };
  await assert.rejects(verifyEtcdCasReadback(observer, fixture, 4800));
  const before = calls;
  await assert.rejects(verifyEtcdCasReadback(observer, fixture, 4801));
  assert.equal(calls, before);
  assert.ok(prefix.length > 0);
});

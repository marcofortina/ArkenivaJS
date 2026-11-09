// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import {
  connectEtcd,
  etcdConnection,
  nativeEtcd,
  verifyEtcd,
  verifyEtcdCasReadback,
  cleanupEtcd,
  closeEtcdWorkload,
} from '../etcd-workload.mjs';
import { etcdWindowWorkload } from '../etcd-window-workload.mjs';

// Admission/cleanup schema only; these literal timings are not performance evidence.
const records = [
  {
    operation: 'casCreate',
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
  },
];
async function ownedService() {
  assert.equal(process.env.ARKENIVA_ETCD_DISPOSABLE, '1');
  const fixture = {
      url: process.env.ARKENIVA_ETCD_URL,
      namespace: 'comparison_' + randomBytes(16).toString('hex') + '/',
      checkedWindow: true,
    },
    observer = await connectEtcd(fixture, 1048576);
  let service,
    owned = false;
  const close = async () => {
    closeEtcdWorkload(service);
    try {
      await service?.close();
      if (owned) await cleanupEtcd(observer, fixture);
    } finally {
      observer.close();
    }
  };
  try {
    assert.equal(
      (await observer.getAll().prefix(etcdConnection(fixture).physical).limit(1).exec()).kvs.length,
      0,
    );
    owned = true;
    service = await nativeEtcd(fixture);
    await verifyEtcd(service, fixture);
    return { fixture, service, observer, close };
  } catch (error) {
    await close();
    throw error;
  }
}

test(
  'Actual etcd checked windows bound CAS and preserve independently read acknowledged keys',
  { timeout: 30000 },
  async () => {
    const f = await ownedService();
    try {
      const window = etcdWindowWorkload(f.service, f.fixture, { maxCalls: 3 }),
        check = window.validate('casCreate');
      for (let i = 0; i < 3; i++) check(await window.workload.casCreate());
      await assert.rejects(window.workload.casCreate());
      const result = await window.complete(records);
      assert.equal(result.checkedCasCreates, 3);
      assert.equal(result.staleCasRejections, 1);
      const readback = await verifyEtcdCasReadback(f.observer, f.fixture, 3);
      assert.equal(readback.independentlyVerifiedKeys, 3);
      assert.equal(readback.valueBytes, 12);
    } finally {
      await f.close();
    }
  },
);

test(
  'Late actual etcd acknowledgment cannot restore closed observation admission',
  { timeout: 30000 },
  async () => {
    const f = await ownedService(),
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
    const window = etcdWindowWorkload(f.service, f.fixture);
    window.validate('casCreate');
    const pending = window.workload.casCreate();
    try {
      await ready;
      await assert.rejects(window.workload.casCreate());
      await assert.rejects(window.complete(records));
    } finally {
      release();
      await assert.rejects(pending);
      await f.close();
    }
  },
);

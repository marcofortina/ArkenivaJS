// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import {
  nativeMongo,
  connectMongo,
  mongoReadConfiguration,
  verifyMongo,
  prepareMongoRead,
  closeMongoRead,
  dropOwnedMongo,
} from '../mongodb-workload.mjs';
import { mongoWindowWorkload } from '../mongodb-window-workload.mjs';

const operation = 'find-one-owned-bson-document';
// Admission/cleanup schema only; literal timing values are not benchmark observations.
const records = [
  {
    operation,
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
  },
];
async function ownedService() {
  assert.equal(process.env.ARKENIVA_MONGODB_DISPOSABLE, '1');
  const fixture = {
      url: process.env.ARKENIVA_MONGODB_URL,
      collection: 'comparison_' + randomBytes(16).toString('hex'),
      readCollection: 'comparison_' + randomBytes(16).toString('hex'),
      readId: 'read_' + randomBytes(16).toString('hex'),
      marker: 'owned-mongodb-window-document',
      checkedWindow: true,
    },
    service = await nativeMongo(fixture),
    observer = await connectMongo(fixture),
    config = mongoReadConfiguration(fixture);
  let owned = false;
  const close = async () => {
    closeMongoRead(service);
    try {
      if (owned) await dropOwnedMongo(observer, { ...fixture, collection: fixture.readCollection });
    } finally {
      try {
        await observer.close();
      } finally {
        await service.close();
      }
    }
  };
  try {
    await verifyMongo(service, fixture);
    assert.equal(
      (
        await observer
          .db(config.database)
          .listCollections({ name: config.physical }, { nameOnly: true })
          .toArray()
      ).length,
      0,
    );
    owned = true;
    await prepareMongoRead(service, fixture);
    return { service, fixture, close };
  } catch (error) {
    await close();
    throw error;
  }
}

test(
  'Actual MongoDB window bounds checked BSON reads and verifies independent collection retirement',
  { timeout: 30000 },
  async () => {
    const f = await ownedService();
    try {
      const window = mongoWindowWorkload(f.service, f.fixture, { maxCalls: 3 }),
        check = window.validate(operation);
      assert.throws(() => window.validate('foreign'));
      for (let i = 0; i < 3; i++) check(await window.workload[operation]());
      await assert.rejects(window.workload[operation]());
      const result = await window.complete(records);
      for (const key of [
        'checkedBsonReads',
        'actualCallbacks',
        'findCommandsStarted',
        'findCommandsSucceeded',
      ])
        assert.equal(result[key], 3);
      for (const key of [
        'findCommandsFailed',
        'getMoreCommandsStarted',
        'outstandingCommands',
        'ownedCollectionsRemaining',
        'retainedPrivateResultsAfterCompletion',
        'retainedBsonByteObservationsAfterCompletion',
      ])
        assert.equal(result[key], 0);
      assert.equal(result.wireBytes, null);
      assert.equal(result.independentReadbacks.length, 2);
      assert.ok(
        result.independentReadbacks.every(
          (value) => value.documents === 1 && value.bsonDocumentBytes > 0,
        ),
      );
      await assert.rejects(window.workload[operation]());
    } finally {
      await f.close();
    }
  },
);

test(
  'Late actual MongoDB read completion cannot restore retired observer state',
  { timeout: 30000 },
  async () => {
    const f = await ownedService();
    let release, enter;
    const gate = new Promise((done) => {
        release = done;
      }),
      ready = new Promise((done) => {
        enter = done;
      }),
      original = f.service.findOne.bind(f.service);
    f.service.findOne = async (...args) => {
      const value = await original(...args);
      enter();
      await gate;
      return value;
    };
    const window = mongoWindowWorkload(f.service, f.fixture);
    window.validate(operation);
    const pending = window.workload[operation]();
    try {
      await ready;
      await assert.rejects(window.workload[operation]());
      await assert.rejects(window.complete(records));
    } finally {
      release();
      await assert.rejects(pending);
      await f.close();
    }
  },
);

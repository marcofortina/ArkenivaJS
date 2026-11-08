// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { COMPONENTS } from '@arkenivajs/core';
import { runPureWorker } from '../../pure-worker.mjs';

const key = Symbol('pure-classification-fixture');
function service(fixture, mode, telemetry) {
  if (fixture.failure === 'capacity') adapter.iterations = 10001;
  const lifetime = { closeCalls: 0 };
  let calls = 0;
  return {
    lifetime,
    calls: () => calls,
    async work() {
      const execute = () => {
        calls++;
        if (fixture.failure === 'callback') throw new Error('The owned callback failed');
        telemetry?.addCounter('pure.classification.calls', 1);
        return calls;
      };
      return telemetry
        ? telemetry.withSpan('pure.classification.work', execute, {
            attributes: { route: fixture.failure === 'privacy' ? fixture.marker : 'owned' },
          })
        : execute();
    },
    async close() {
      assert.equal(lifetime.closeCalls, 0);
      lifetime.closeCalls++;
      await writeFile(
        join(fixture.retirementDirectory, mode.toLowerCase() + '.json'),
        JSON.stringify({ mode, calls, closeCalls: lifetime.closeCalls }) + '\n',
        { flag: 'wx', mode: 0o600 },
      );
    },
  };
}
const adapter = {
  name: 'pure-classification',
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  asynchronous: true,
  native: (fixture) => service(fixture, 'BASELINE'),
  framework(fixture, mode) {
    const instrumented = ['STANDARD', 'DETAILED'].includes(mode);
    let owned;
    return {
      key,
      telemetryOptions: {
        labelValues: { route: [fixture.failure === 'privacy' ? fixture.marker : 'owned'] },
      },
      plugin: {
        id: 'pure-classification',
        version: '1.0.0',
        capabilities: new Set(),
        dependencies: instrumented ? ['telemetry'] : [],
        init(context) {
          owned = service(
            fixture,
            mode,
            instrumented ? context.require(COMPONENTS.telemetry) : undefined,
          );
          context.provide(key, owned);
        },
        close: () => owned.close(),
      },
    };
  },
  verify(owned) {
    assert.equal(owned.calls(), 0);
    return { callsBeforeWorkload: 0 };
  },
  workload: (owned) => ({ increment: () => owned.work() }),
  complete(owned, { measure, records }) {
    assert.equal(owned.calls(), measure ? 120 : 0);
    assert.equal(records.length, measure ? 1 : 0);
    return { actualCalls: owned.calls(), executionMeasure: measure, lifetime: owned.lifetime };
  },
  close: (owned) => owned.close(),
};
runPureWorker(adapter);

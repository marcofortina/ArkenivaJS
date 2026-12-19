// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm, access } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createApplication } from '@arkenivajs/core';
import { dataJsonPlugin, JSON_CAPABILITY } from '@arkenivajs/data-json';
import {
  nativeJson,
  verifyJson,
  jsonSettings,
  jsonWorkload,
  completeJsonWorkload,
  jsonIterations,
  jsonWarmupIterations,
} from '../json-workload.mjs';

test(
  'Native and public JSON workflows preserve explicit projection semantics and reject unknown catalogs',
  { timeout: 15000 },
  async () => {
    const app = await createApplication({
      service: { name: 'json-comparison-test', version: '1.0.0', environment: 'test' },
      plugins: [dataJsonPlugin(jsonSettings())],
    });
    try {
      await app.start();
      const actual = app.resolve(JSON_CAPABILITY);
      for (const service of [nativeJson(), actual]) {
        assert.equal(verifyJson(service, { marker: 'owned-json-test' }).operationsVerified, 4);
        assert.throws(() => service.parse('{"broken":'));
        assert.throws(() => service.validate({}, 'unknown'));
        assert.throws(() => service.transform({}, 'unknown'));
        assert.throws(() => service.transform({}, 'comparison.projection.v1'));
      }
      assert.throws(() => actual.parse('{"__proto__":{"polluted":true}}'));
      assert.equal(Object.hasOwn(Object.prototype, 'polluted'), false);
      const value = actual.parse('{"nested":{"values":["001"]}}');
      assert.equal(Object.getPrototypeOf(value), null);
      assert.equal(Object.isFrozen(value.nested.values), true);
    } finally {
      await app.stop();
    }
  },
);

test(
  'Four JSON profiles verify actual native schema and declarative workflows without incomplete worker sampling',
  { timeout: 30000 },
  async () => {
    const requested = process.env.ARKENIVA_JSON_VERIFY_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-json-verify-'))
          : undefined,
      directory = requested ?? temporary;
    const script = fileURLToPath(new URL('../json.mjs', import.meta.url));
    try {
      if (requested !== undefined) {
        assert.ok(isAbsolute(requested));
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url))),
          retained = resolve(directory);
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      const output = join(directory, 'verify');
      await promisify(execFile)(process.execPath, [script, '--verify', output], {
        timeout: 25000,
        maxBuffer: 1048576,
      });
      const encoded = await readFile(join(output, 'report.json'), 'utf8');
      const report = JSON.parse(encoded);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.records.length, 4);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.doesNotMatch(encoded, /owned-json-private-value/);
      assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), false);
      for (const row of report.records) {
        assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
        assert.deepEqual(row.verification, {
          operationsVerified: 4,
          schemaRejectionPathVerified: true,
          arrayOrderAndEmptyPreserved: true,
          missingOmittedAndNullPreserved: true,
          explicitScalarConversionVerified: true,
          inputUnchanged: true,
          deterministicSerializationVerified: true,
        });
        assert.deepEqual(row.records, []);
        assert.equal(row.resource, null);
        assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
        if (row.quality) assert.ok(row.quality.metricSeries > 0);
      }
      const unsupported = join(directory, 'unsupported');
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, '--full', unsupported], { timeout: 5000 }),
      );
      await assert.rejects(access(unsupported));
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

test('JSON workload reconciles each result and rejects dropped, altered or excessive completions', () => {
  const fixture = { marker: 'owned-json-test' },
    records = ['parse', 'stringify', 'validate', 'transform'].map((operation) => ({
      operation,
      sampleCount: jsonIterations,
      warmupIterations: jsonWarmupIterations,
    }));
  for (const fault of [undefined, 'altered', 'dropped', 'excessive', 'input']) {
    const service = nativeJson();
    if (fault === 'altered') service.transform = () => ({ code: '001' });
    if (fault === 'input') {
      const validate = service.validate;
      service.validate = (input, id) => {
        const result = validate(input, id);
        input.profile.label = 'changed';
        return result;
      };
    }
    const workload = jsonWorkload(service, fixture);
    assert.throws(() => jsonWorkload(service, fixture));
    for (const [operation, work] of Object.entries(workload)) {
      const count = jsonIterations + jsonWarmupIterations - (fault === 'dropped' ? 1 : 0);
      for (let index = 0; index < count; index++) work();
      if (fault === 'excessive') assert.throws(work);
      assert.ok(records.some((record) => record.operation === operation));
    }
    if (['altered', 'dropped', 'input'].includes(fault))
      assert.throws(() => completeJsonWorkload(service, { fixture, measure: true, records }));
    else
      assert.deepEqual(completeJsonWorkload(service, { fixture, measure: true, records }), {
        sampledOperations: 400,
        warmupOperations: 80,
        checkedResults: 480,
        inputUnchanged: true,
        exactProjectionVerified: true,
        boundedRetainedResults: true,
      });
    assert.deepEqual(completeJsonWorkload(service, { fixture, measure: false, records: [] }), {
      sampledOperations: 0,
      warmupOperations: 0,
      checkedResults: 0,
    });
  }
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { headerWindowWorkload } from '../http-security-window-workload.mjs';
import {
  nativeHeaders,
  verifyHeaders,
  headerExchange,
  verifyHeaderResponse,
  headerSourceObservations,
  closeHeaderObservations,
} from '../http-security-workload.mjs';

const fixtureFor = () => ({
  marker: 'owned-private-checked-header',
  checkedWindow: true,
  maxHeaderRequests: 4,
});
const records = [
  {
    operation: 'headers',
    helperCalls: 2,
    warmupHelperCalls: 1,
    sampleCount: 2,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];

test('Checked header capacities and ambiguous origins fail before network effects', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => headerWindowWorkload({}, fixtureFor(), { maxCalls }));
  for (const maxHeaderRequests of [0, 4802, 1.5])
    await assert.rejects(nativeHeaders({ ...fixtureFor(), maxHeaderRequests }));
  for (const address of [
    'http://user:pass@127.0.0.1:1',
    'http://127.0.0.1:0',
    'http://127.0.0.1:1/other',
    'http://127.0.0.1:1?override=true',
    'http://127.0.0.1:1/#fragment',
  ])
    assert.throws(() => headerExchange({ address: () => address }, '/headers'));
});

test('Actual Helmet windows validate complete headers, reject concurrency and reconcile route handlers', async () => {
  const fixture = fixtureFor(),
    service = await nativeHeaders(fixture);
  try {
    await verifyHeaders(service, fixture);
    const original = await headerExchange(service, '/missing', { awaitSocketClose: true });
    for (const changed of [
      { ...original, status: 200 },
      ...[
        'content-security-policy',
        'strict-transport-security',
        'x-content-type-options',
        'referrer-policy',
      ].map((field) => ({ ...original, headers: { ...original.headers, [field]: 'invalid' } })),
      {
        ...original,
        headers: { ...original.headers, 'content-security-policy-report-only': 'invalid' },
      },
    ])
      assert.throws(() => verifyHeaderResponse(changed, fixture, 404));
    const active = headerWindowWorkload(service, fixture, { maxCalls: 3 }),
      check = active.validate('headers');
    assert.throws(() => active.validate('unknown'));
    for (let index = 0; index < 3; index++) {
      const pending = active.workload.headers();
      if (index === 0) await assert.rejects(active.workload.headers());
      const value = await pending;
      assert.throws(() => check(false));
      check(value);
    }
    await assert.rejects(active.workload.headers());
    const result = active.complete({ measure: true, records });
    assert.equal(result.checkedHeaderResponses, 3);
    assert.equal(result.actualSuccessHandlers, 4);
    assert.equal(result.actualFailureHandlers, 1);
    assert.equal(result.rejectedRequests, 0);
    assert.equal(result.retainedResults, 0);
    assert.equal(result.physicalSocketsClosed, true);
    assert.equal(result.csrfMeasured, false);
    assert.equal(result.tlsMeasured, false);
    assert.throws(() => headerSourceObservations(fixture));
    await assert.rejects(active.workload.headers());
  } finally {
    await service.close();
    closeHeaderObservations(fixture);
  }
});

test('Unchecked actual header results cannot complete a checked window', async () => {
  const fixture = fixtureFor(),
    service = await nativeHeaders(fixture);
  try {
    await verifyHeaders(service, fixture);
    const active = headerWindowWorkload(service, fixture);
    active.validate('headers');
    for (let index = 0; index < 3; index++) await active.workload.headers();
    assert.throws(() => active.complete({ measure: true, records }));
  } finally {
    await service.close();
    closeHeaderObservations(fixture);
  }
});

test('The real header response verifier rejects changed or extended JSON contents', async () => {
  const fixture = { ...fixtureFor(), maxHeaderRequests: 1 },
    service = await nativeHeaders(fixture);
  try {
    const result = await headerExchange(service, '/headers', { awaitSocketClose: true });
    verifyHeaderResponse(result, fixture);
    for (const body of [
      JSON.stringify({ value: 'foreign' }),
      JSON.stringify({ value: fixture.marker, extra: true }),
      'invalid-json',
    ])
      assert.throws(() => verifyHeaderResponse({ ...result, body }, fixture));
  } finally {
    await service.close();
    closeHeaderObservations(fixture);
  }
});

test('Excess actual header requests remain explicit failures instead of a truncated handler count', async () => {
  const fixture = fixtureFor(),
    service = await nativeHeaders(fixture);
  try {
    await verifyHeaders(service, fixture);
    const active = headerWindowWorkload(service, fixture),
      check = active.validate('headers');
    for (let index = 0; index < 3; index++) check(await active.workload.headers());
    assert.equal(
      (await headerExchange(service, '/headers', { awaitSocketClose: true })).status,
      500,
    );
    assert.equal(headerSourceObservations(fixture).rejectedRequests, 1);
    assert.throws(() => active.complete({ measure: true, records }));
  } finally {
    await service.close();
    closeHeaderObservations(fixture);
  }
});

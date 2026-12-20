// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { isAbsolute, normalize } from 'node:path';
import { TextDecoder } from 'node:util';

export const sharedProfiles = Object.freeze(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);
export const sharedOrigin = 'https://owned-shared-subscription.example.test';

/** Preserve the four-connection default; the only additional reviewed corpus has 100 peers. */
export function sharedLoadPlan(connections = 4) {
  assert.ok([4, 100].includes(connections), 'Select the reviewed four- or 100-connection corpus');
  return Object.freeze({
    connections,
    applicationPods: connections === 4 ? 2 : 4,
    connectionsPerPod: connections === 4 ? 2 : 25,
    sourceCapacityPerPod: connections === 4 ? 4 : 25,
    sourceQueueCapacity: 4,
    expectedDeliveriesPerProfile: connections === 4 ? 11 : 288,
    expectedCrossProcessDeliveriesPerProfile: connections === 4 ? 5 : 212,
    maximumRawBytes: connections === 4 ? 65536 : 262144,
    idleMilliseconds: connections === 4 ? 40 : 1200,
  });
}

/** Only an operator-provided disposable production fixture can activate this integration. */
export function sharedFixtureConfiguration(environment) {
  assert.equal(environment.ARKENIVA_GRAPHQL_DISPOSABLE_NETWORK, '1');
  assert.equal(environment.ARKENIVA_GRAPHQL_PRODUCTION_FIXTURE, '1');
  assert.equal(environment.ARKENIVA_NATS_DISPOSABLE, '1');
  const result = {};
  for (const [key, variable] of Object.entries({
    host: 'ARKENIVA_GRAPHQL_AUTHORITY_HOST',
    certificateFile: 'ARKENIVA_GRAPHQL_AUTHORITY_CERT',
    privateKeyFile: 'ARKENIVA_GRAPHQL_AUTHORITY_KEY',
    caFile: 'ARKENIVA_GRAPHQL_SHARED_CA',
    brokerUrl: 'ARKENIVA_NATS_URL',
    closedBrokerUrl: 'ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL',
  })) {
    const value = environment[variable];
    assert.ok(
      typeof value === 'string' &&
        value.length > 0 &&
        Buffer.byteLength(value) <= 65536 &&
        !/[\0\r\n]/.test(value),
      'The owned production fixture is incomplete',
    );
    result[key] = value;
  }
  assert.match(result.host, /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/);
  for (const key of ['certificateFile', 'privateKeyFile', 'caFile'])
    assert.ok(isAbsolute(result[key]) && normalize(result[key]) === result[key]);
  for (const key of ['brokerUrl', 'closedBrokerUrl']) {
    const url = new URL(result[key]);
    assert.equal(url.protocol, 'tls:');
    assert.ok(url.username && url.password && url.port);
    for (const field of ['caFile', 'certFile', 'keyFile', 'prefix'])
      assert.ok(url.searchParams.get(field));
  }
  const broker = new URL(result.brokerUrl),
    closed = new URL(result.closedBrokerUrl);
  assert.notEqual(closed.port, broker.port);
  closed.port = broker.port;
  assert.equal(
    closed.href,
    broker.href,
    'The negative endpoint must differ only in its fixture-owned closed port',
  );
  return Object.freeze(result);
}

export function sharedMetadata(metadata, observations = {}) {
  return {
    ...metadata,
    scenarioId: 'graphql-subscription-production-shared-nats',
    fixtureClassification: 'owned production-policy shared mTLS fixture',
    timed: false,
    status: 'UNVERIFIED',
    sampleCount: 0,
    runIterationCount: 1,
    percentiles: null,
    throughput: null,
    errorRate: null,
    cpuDelta: null,
    rssStatistics: null,
    queueDropCount: null,
    measurementCoverage: {
      classification: 'finite functional cross-process delivery and recovery',
      worker:
        'Coordinator clients, IPC, transparent owned fault relay and raw capture plus independently observed application processes; module preloads included only in complete supervisor lifetime',
      supervisor:
        'Complete owned process tree; issuer/collector parent and broker resources excluded; process windows are nonadditive',
      unsupported: [
        'broker CPU/RAM',
        'per-tenant resources',
        'NATS pool capacity',
        'sustained event capacity',
        'native complete policy equivalence',
        'latency distribution',
        'durability',
        'five repetitions/hour soak',
      ],
    },
    ...observations,
    measured: false,
    releaseGate: false,
  };
}

export function sharedPrivateValues(fixture) {
  const url = new URL(fixture.brokerUrl);
  return [
    ...Object.values(fixture).filter((value) => typeof value === 'string'),
    decodeURIComponent(url.username),
    decodeURIComponent(url.password),
    url.username,
    url.password,
    ...['caFile', 'certFile', 'keyFile', 'prefix'].map((key) => url.searchParams.get(key)),
    'subscription($slow:Boolean!){ counterChanged(slow:$slow) }',
  ].filter(Boolean);
}

/** Streaming strict UTF8 keeps private values detectable even across a multibyte read/log boundary. */
export function sharedPrivacyScanner(privateValues) {
  const decoder = new TextDecoder('utf-8', { fatal: true }),
    maximum = Math.max(1, ...privateValues.map((value) => value.length));
  assert.ok(maximum <= 131072);
  let tail = '';
  const check = (text) => {
    const combined = tail + text;
    for (const value of privateValues)
      assert.equal(
        combined.includes(value),
        false,
        'Private shared fixture input reached an observation',
      );
    tail = combined.slice(-maximum);
    return text;
  };
  return {
    write: (chunk) => check(decoder.decode(chunk, { stream: true })),
    finish() {
      const text = check(decoder.decode());
      tail = '';
      return text;
    },
  };
}

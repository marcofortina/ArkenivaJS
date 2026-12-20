// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import dns from 'node:dns/promises';

export const dnsTypes = Object.freeze([
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'NS',
  'PTR',
  'SOA',
  'SRV',
  'TXT',
  'CAA',
  'NAPTR',
]);
export const dnsSettings = (fixture) => ({
  resolvers: [{ name: 'lab', servers: [fixture.server] }],
  defaultResolver: 'lab',
  maxConcurrency: 1,
  timeoutMs: 1000,
});

/** Native c-ares/getaddrinfo calls and result shaping on the controlled authority, without framework instrumentation. */
export function nativeDns(fixture) {
  const withoutType = (row) => {
    const { type, ...value } = row;
    void type;
    return value;
  };
  const resolver = new dns.Resolver({ timeout: 1000, tries: 1 });
  resolver.setServers([fixture.server]);
  return {
    async resolve({ hostname, type }) {
      if (type === 'A' || type === 'AAAA') {
        const answers = await (type === 'A'
          ? resolver.resolve4(hostname, { ttl: true })
          : resolver.resolve6(hostname, { ttl: true }));
        return answers.map((row) => ({ address: row.address, ttlSeconds: row.ttl }));
      }
      if (['CNAME', 'NS', 'PTR'].includes(type)) {
        const method = { CNAME: 'resolveCname', NS: 'resolveNs', PTR: 'resolvePtr' }[type];
        return (await resolver[method](hostname)).map((value) => ({ hostname: value }));
      }
      if (type === 'TXT')
        return (await resolver.resolveTxt(hostname)).map((segments) => ({ segments }));
      if (type === 'SOA') return [withoutType(await resolver.resolveSoa(hostname))];
      if (type === 'CAA')
        return (await resolver.resolveCaa(hostname)).map((row) => {
          const tag = Object.keys(row).find((key) => key !== 'critical' && key !== 'type');
          return { critical: row.critical, tag, value: row[tag] };
        });
      const method = { MX: 'resolveMx', SRV: 'resolveSrv', NAPTR: 'resolveNaptr' }[type];
      return (await resolver[method](hostname)).map(withoutType);
    },
    async lookup(hostname, options) {
      const value = await dns.lookup(hostname, options);
      return Array.isArray(value) ? value : [value];
    },
    reverse: (address) => resolver.reverse(address),
    getResolvers: () => Object.freeze(['lab']),
    close() {
      resolver.cancel();
    },
  };
}

export function dnsWorkload(service, fixture) {
  let sequence = 0;
  const work = Object.fromEntries(
    dnsTypes.map((type) => [
      'resolve' + type,
      () => service.resolve({ hostname: 'sample' + sequence++ + '.' + fixture.hostname, type }),
    ]),
  );
  return Object.freeze({
    ...work,
    lookupOs: () => service.lookup('127.0.0.1', { family: 4, all: true }),
    // Unlike the literal fast path, this name requires an OS lookup.
    lookupHost: () => service.lookup('localhost', { family: 4, all: false }),
    reverse: () => service.reverse('198.51.100.' + (1 + (sequence++ % 200))),
    resolverNames: () => service.getResolvers(),
  });
}

function dnsExpectedRecords() {
  return {
    A: [{ address: '192.0.2.11', ttlSeconds: 30 }],
    AAAA: [{ address: '2001:db8::1', ttlSeconds: 30 }],
    CNAME: [{ hostname: 'target.internal.test' }],
    NS: [{ hostname: 'ns.internal.test' }],
    PTR: [{ hostname: 'ptr.internal.test' }],
    MX: [{ exchange: 'mail.internal.test', priority: 10 }],
    SRV: [{ name: 'db.internal.test', port: 5432, priority: 10, weight: 5 }],
    TXT: [{ segments: ['first', 'second'] }, { segments: ['separate'] }],
    SOA: [
      {
        nsname: 'ns.internal.test',
        hostmaster: 'hostmaster.internal.test',
        serial: 42,
        refresh: 300,
        retry: 60,
        expire: 3600,
        minttl: 30,
      },
    ],
    CAA: [{ critical: 0, tag: 'issue', value: 'ca.internal.test' }],
    NAPTR: [
      {
        order: 10,
        preference: 20,
        flags: 'S',
        service: 'SIP+D2U',
        regexp: '',
        replacement: '_sip._udp.internal.test',
      },
    ],
  };
}

export async function verifyDns(service, fixture) {
  const expected = dnsExpectedRecords();
  for (const type of dnsTypes)
    assert.deepEqual(await service.resolve({ hostname: fixture.hostname, type }), expected[type]);
  const workload = dnsWorkload(service, fixture);
  for (const operation of ['lookupOs', 'lookupHost'])
    dnsResultValidator(operation)(await workload[operation]());
  assert.deepEqual(await service.reverse('192.0.2.25'), ['ptr.internal.test']);
  assert.deepEqual(service.getResolvers(), ['lab']);
  return { checkedRecordFamilies: dnsTypes.length, osLookupAndReverse: true, resolverNames: true };
}

/** Declare the same fixed corpus to the coordinator and each owned worker. */
export const dnsOperations = Object.freeze([
  ...dnsTypes.map((type) => 'resolve' + type),
  'lookupOs',
  'lookupHost',
  'reverse',
  'resolverNames',
]);

/** A rejected resolver label increments a plugin counter outside SDK drop statistics. */
export function verifyDnsTelemetry(profiles) {
  // Both lookup variants share one OS series. Reverse PTR and resolve PTR are distinct.
  const series = dnsTypes.length + 2;
  for (const mode of ['STANDARD', 'DETAILED']) {
    const quality = profiles.find((row) => row.mode === mode)?.quality;
    // Three instruments per operation/type/profile plus the shared in-flight gauge.
    assert.equal(quality?.metricSeries, 3 * series + 1, 'Incomplete DNS telemetry series');
    assert.equal(quality.instruments, 4, 'Unexpected DNS instrument or dropped observation');
  }
}

/** Consume each wire result without adding query names or answers to observations. */
export function dnsResultValidator(operation) {
  assert.ok(dnsOperations.includes(operation));
  const type = dnsTypes.find((type) => 'resolve' + type === operation),
    expected = type
      ? dnsExpectedRecords()[type]
      : operation === 'lookupOs' || operation === 'lookupHost'
        ? [{ address: '127.0.0.1', family: 4 }]
        : operation === 'reverse'
          ? ['ptr.internal.test']
          : ['lab'];
  return (value) => assert.deepEqual(value, expected);
}

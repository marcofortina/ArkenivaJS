// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { Writable } from 'node:stream';
import { createApplication } from '@arkenivajs/core';
import { loggingPlugin } from '@arkenivajs/logging';
import { telemetryPlugin } from '@arkenivajs/telemetry';
import { dnsPlugin, DNS_CAPABILITY } from '@arkenivajs/dns';
import type { DnsService } from '@arkenivajs/dns';
import { startDnsFixture } from '../dist/fixture.js';

interface Point {
  attributes: { key: string; value: { stringValue?: string } }[];
  asDouble?: number;
  sum?: number;
  count?: string | number;
}

for (const mode of ['standard', 'detailed'] as const)
  test(
    `Native DNS exports bounded results and admission failures through the ${mode} SDK`,
    { timeout: 10000 },
    async () => {
      const fixture = await startDnsFixture(),
        envelopes: {
          resourceMetrics?: {
            scopeMetrics: {
              metrics: {
                name: string;
                unit: string;
                histogram?: { dataPoints: Point[] };
                sum?: { dataPoints: Point[] };
                gauge?: { dataPoints: Point[] };
              }[];
            }[];
          }[];
        }[] = [],
        logs: string[] = [];
      const collector = createServer(async (request, response) => {
        const chunks: Buffer[] = [];
        for await (const chunk of request) chunks.push(chunk);
        envelopes.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        response.setHeader('content-type', 'application/json');
        response.end('{}');
      });
      await new Promise<void>((resolve) => collector.listen(0, '127.0.0.1', resolve));
      const endpoint = collector.address();
      assert.ok(endpoint && typeof endpoint === 'object');
      const destination = new Writable({
        write(chunk: Buffer, _encoding, done) {
          logs.push(chunk.toString('utf8'));
          done();
        },
      });
      const app = await createApplication({
        service: { name: 'dns-observation-fixture', version: '1.0.0', environment: 'test' },
        logging: { level: 'debug' },
        telemetry: { mode, samplingRatio: 1 },
        plugins: [
          dnsPlugin({
            resolvers: [{ name: 'lab', servers: [fixture.server] }],
            maxConcurrency: 1,
            timeoutMs: 4000,
          }),
          telemetryPlugin({
            endpoint: 'http://127.0.0.1:' + endpoint.port,
            allowInsecureLoopback: true,
            exportTimeoutMs: 1000,
            exportIntervalMs: 15000,
            labelValues: { 'dns.resolver': ['lab', 'os'] },
          }),
          loggingPlugin({ destination }),
        ],
      });
      try {
        await app.start();
        const dns = app.resolve<DnsService>(DNS_CAPABILITY);
        await app.telemetry.measure('dns.fixture', () =>
          dns.resolve({ hostname: 'private.internal.test', type: 'A' }),
        );
        // The public timeout must leave the unanswered native query in its slot.
        await assert.rejects(
          dns.resolve({ hostname: 'timeout.private.test', type: 'A' }, { timeoutMs: 100 }),
          { code: 'EK_DNS_TIMEOUT' },
        );
        await assert.rejects(dns.lookup('localhost'), { code: 'EK_DNS_TEMPORARY' });
        await assert.rejects(
          dns.reverse('192.0.2.25', {}, { signal: AbortSignal.abort('private-reason') }),
          { code: 'EK_ABORTED' },
        );
        await app.telemetry.flush();
        await app.logger.flush();
        const metrics = envelopes
          .flatMap((envelope) => envelope.resourceMetrics ?? [])
          .flatMap((resource) => resource.scopeMetrics.flatMap((scope) => scope.metrics));
        const histogram = metrics.find((metric) => metric.name === 'dns.duration.ms');
        assert.equal(histogram?.unit, 'ms');
        const operations = metrics.find((metric) => metric.name === 'dns.operation.count')?.sum,
          records = metrics.find((metric) => metric.name === 'dns.response.records'),
          gauge = metrics.find((metric) => metric.name === 'dns.inflight')?.gauge;
        assert.equal(records?.unit, '{record}');
        assert.equal(gauge?.dataPoints[0]?.asDouble, 1);
        assert.equal(fixture.requests, 2);
        assert.equal(operations?.dataPoints.length, 4);
        for (const [outcome, operation, type, resolver, responses] of [
          ['ok', 'resolve', 'A', 'lab', 1],
          ['EK_DNS_TIMEOUT', 'resolve', 'A', 'lab', 0],
          ['EK_DNS_TEMPORARY', 'lookup', 'OS', 'os', 0],
          ['EK_ABORTED', 'reverse', 'PTR', 'lab', 0],
        ] as const) {
          const matches = (point: Point) =>
            point.attributes.some(
              ({ key, value }) => key === 'dns.outcome' && value.stringValue === outcome,
            );
          const count: Point | undefined = operations?.dataPoints.find(matches),
            duration: Point | undefined = histogram?.histogram?.dataPoints.find(matches);
          assert.equal(count?.asDouble, 1);
          assert.deepEqual(
            Object.fromEntries(count.attributes.map(({ key, value }) => [key, value.stringValue])),
            {
              'dns.operation': operation,
              'dns.type': type,
              'dns.resolver': resolver,
              'dns.outcome': outcome,
            },
          );
          assert.equal(records.sum?.dataPoints.find(matches)?.asDouble, responses);
          assert.equal(Number(duration?.count), 1);
          assert.ok((duration?.sum ?? -1) >= 0);
        }
        assert.equal(logs.filter((line) => line.includes('dns.operation.complete')).length, 4);
        const wire = JSON.stringify(envelopes) + logs.join('');
        assert.ok(!wire.includes('private.internal.test'));
        assert.ok(!wire.includes('private.test'));
        assert.ok(!wire.includes('localhost'));
        assert.ok(!wire.includes('private-reason'));
        assert.ok(!wire.includes('192.0.2.25'));
        assert.ok(!wire.includes(fixture.server));
        assert.ok(!wire.includes('192.0.2.11'));
      } finally {
        await app.stop();
        await fixture.close();
        collector.closeAllConnections();
        await new Promise<void>((resolve) => collector.close(() => resolve()));
        destination.end();
      }
    },
  );

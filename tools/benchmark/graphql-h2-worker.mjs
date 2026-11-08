// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createGraphqlH2Server, graphqlH2Cycle, verifyGraphqlH2 } from './graphql-h2-workload.mjs';
import { createGraphqlRawWriter, graphqlSustainedOffers } from './graphql-sustained-policy.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import { createRoutingPrivateWriter } from './routing-sustained-policy.mjs';

/** One explicit transport/profile; every operation includes a real fresh TLS exchange and retirement. */
export async function runGraphqlH2Worker(input) {
  let server,
    stop,
    raw,
    wireRaw,
    verification,
    warmup,
    measurement,
    resource = null,
    rawArtifact,
    wireArtifact,
    instrumentation;
  let stage = 'setup',
    outcome;
  const phase = async (seconds, writer) => {
    const before = server.stats(),
      client = {
        completed: 0,
        requestsClosed: 0,
        socketsClosed: 0,
        sessionsClosed: 0,
        statuses: {},
        httpVersions: {},
        alpn: {},
        tlsVersions: {},
        failedCodes: {},
      };
    const observed = await graphqlSustainedOffers(
      async (index, tenantIndex) => {
        try {
          const response = await graphqlH2Cycle(
            server,
            input.fixture,
            input.transport,
            tenantIndex,
          );
          if (writer)
            wireRaw.append({
              index,
              tenantIndex,
              connectAndTlsMs: response.handshakeFromStartMs,
              postHandshakeMs: response.elapsedMs - response.handshakeFromStartMs,
              totalWireMs: response.elapsedMs,
              status: response.status,
              httpVersion: response.httpVersion,
              alpn: response.tls.alpn,
              tlsProtocol: response.tls.protocol,
              authorized: response.tls.authorized,
              resumed: response.tls.resumed,
              cipher: response.tls.cipher,
              requestClosed: response.requestClosed,
              sessionClosed: response.sessionClosed,
              socketClosed: response.socketClosed,
            });
          client.completed++;
          client.requestsClosed += Number(response.requestClosed);
          client.socketsClosed += Number(response.socketClosed);
          client.sessionsClosed += Number(response.sessionClosed === true);
          for (const [field, value] of [
            ['statuses', response.status],
            ['httpVersions', response.httpVersion],
            ['alpn', response.tls.alpn],
            ['tlsVersions', response.tls.protocol],
          ])
            client[field][value] = (client[field][value] ?? 0) + 1;
        } catch (error) {
          const code = [
            'ERR_ASSERTION',
            'ERR_TLS_CERT_ALTNAME_INVALID',
            'ABORT_ERR',
            'ETIMEDOUT',
            'ERR_GRAPHQL_WIRE',
          ].includes(error?.code)
            ? error.code
            : 'other';
          client.failedCodes[code] = (client.failedCodes[code] ?? 0) + 1;
          throw error;
        }
      },
      {
        rate: input.rate,
        seconds,
        concurrency: input.concurrency,
        maxObservations: input.maxObservations,
      },
      writer,
    );
    await server.drainWire();
    const after = server.stats(),
      count = observed.completed,
      isH2 = input.transport === 'http2';
    assert.equal(
      observed.errors + observed.schedulingDrops + observed.saturationDrops + observed.pending,
      0,
    );
    assert.equal(after.callbacks - before.callbacks, count);
    assert.equal(client.completed, count);
    assert.equal(client.requestsClosed, count);
    assert.equal(client.socketsClosed, count);
    assert.equal(client.sessionsClosed, isH2 ? count : 0);
    assert.deepEqual(client.statuses, count ? { 200: count } : {});
    assert.deepEqual(client.httpVersions, count ? { [isH2 ? '2.0' : '1.1']: count } : {});
    assert.deepEqual(client.alpn, count ? { [isH2 ? 'h2' : 'http/1.1']: count } : {});
    assert.equal(
      after.wire.observerFailures +
        after.wire.unexpectedHttpVersions +
        after.wire.resumedHandshakes +
        after.wire.activeHttp2Sessions +
        after.wire.http2SessionErrors,
      0,
    );
    assert.equal(after.wire.successfulHandshakes, count);
    assert.equal(after.wire.http2Requests, isH2 ? count : 0);
    assert.equal(after.wire.http11Requests, isH2 ? 0 : count);
    assert.equal(after.wire.http2SessionsOpened, isH2 ? count : 0);
    assert.equal(after.wire.http2SessionsClosed, after.wire.http2SessionsOpened);
    return { ...observed, client, serverWire: after.wire };
  };
  try {
    server = await createGraphqlH2Server(input.fixture, input.mode, input);
    stage = 'verification';
    verification = await verifyGraphqlH2(server, input.fixture);
    await server.resetWire();
    stage = 'warmup';
    warmup = await phase(input.warmupSeconds);
    await server.resetWire();
    if (input.measuredSeconds) {
      raw = await createGraphqlRawWriter(input.rawPath, input.maxRawBytes);
      wireRaw = await createRoutingPrivateWriter(
        resolve(input.directory, 'wire.jsonl'),
        input.maxRawBytes ?? 16777216,
      );
      stop = observeSessionsParent();
    }
    stage = 'measurement';
    measurement = await phase(input.measuredSeconds, raw);
    if (stop) {
      const finish = stop;
      stop = undefined;
      resource = await finish.finishAsync();
    }
    if (raw) {
      const writer = raw;
      raw = undefined;
      rawArtifact = await writer.close();
    }
    if (wireRaw) {
      const writer = wireRaw;
      wireRaw = undefined;
      wireArtifact = await writer.close();
      assert.equal(wireArtifact.records, measurement.completed);
    }
    stage = 'exports';
    instrumentation = await server.complete();
    assert.equal(instrumentation.logFailure, false);
    if (instrumentation.telemetry)
      for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures', 'activeSpans'])
        assert.equal(instrumentation.telemetry[key], 0);
    if (instrumentation.meter) {
      for (const key of ['dropped', 'failedExports', 'queueDepth'])
        assert.equal(instrumentation.meter[key], 0);
      assert.equal(instrumentation.meter.enqueued, instrumentation.meter.exported);
      assert.ok(instrumentation.usage.graphqlChildren >= warmup.completed + measurement.completed);
    }
    outcome = {
      ok: true,
      report: {
        mode: input.mode,
        transport: input.transport,
        verification,
        warmup,
        measurement,
        resource,
        rawArtifact,
        wireArtifact,
        instrumentation,
        classification: input.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: input.kind === 'measure',
        timed: Boolean(rawArtifact?.count || resource?.elapsedMs > 0),
        releaseGate: false,
      },
    };
  } catch (error) {
    if (stop) {
      const finish = stop;
      resource = await finish.finishAsync();
    }
    if (raw) {
      const writer = raw;
      rawArtifact = await writer.close();
    }
    if (wireRaw) wireArtifact = await wireRaw.close();
    outcome = {
      ok: false,
      report: {
        mode: input.mode,
        transport: input.transport,
        stage,
        classification: input.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: input.kind === 'measure',
        timed: Boolean(rawArtifact?.count || resource?.elapsedMs > 0),
        errorCode: [
          'ERR_ASSERTION',
          'ERR_BENCHMARK_CAPACITY',
          'ETIMEDOUT',
          'ERR_GRAPHQL_WIRE',
        ].includes(error?.code)
          ? error.code
          : 'other',
        verification,
        warmup,
        measurement,
        resource,
        rawArtifact,
        wireArtifact,
        observed: server?.stats(),
        instrumentation,
        releaseGate: false,
      },
    };
  } finally {
    try {
      await server?.close();
      if (outcome) outcome.report.cleanupComplete = true;
    } catch {
      outcome = {
        ok: false,
        report: {
          ...outcome?.report,
          stage: 'cleanup',
          cleanupComplete: false,
          releaseGate: false,
        },
      };
    }
  }
  return outcome;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', async (input) => {
    let outcome;
    try {
      outcome = await runGraphqlH2Worker(input);
    } catch {
      outcome = { ok: false, report: { stage: 'cleanup', releaseGate: false } };
    }
    process.send(outcome, () => process.disconnect());
  });

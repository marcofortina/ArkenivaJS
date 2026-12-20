// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  createGraphqlSustainedServer,
  graphqlSustainedCycle,
  graphqlSustainedRequest,
  graphqlSustainedDocuments,
} from './graphql-sustained-workload.mjs';
import { createGraphqlRawWriter, graphqlSustainedOffers } from './graphql-sustained-policy.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';

/** Every control executes over a real listener and checks actual native SQL dispatch. */
export async function verifyGraphqlSustained(server, fixture) {
  const key = randomUUID(),
    receipts = [];
  for (let tenant = 0; tenant < 2; tenant++) {
    await graphqlSustainedCycle(server, fixture, 'simple-query', tenant);
    const before = server.stats().businessStatements;
    await graphqlSustainedCycle(server, fixture, 'nested-loader', tenant);
    assert.equal(
      server.stats().businessStatements - before,
      2,
      'A hundred parents must use two actual business statements',
    );
    const mutationBefore = server.stats().businessStatements;
    receipts.push(await graphqlSustainedCycle(server, fixture, 'mutation', tenant, false, key));
    assert.equal(server.stats().businessStatements - mutationBefore, 3);
    const failureBefore = server.stats().businessStatements;
    await graphqlSustainedCycle(server, fixture, 'mutation', tenant, true);
    assert.equal(server.stats().businessStatements, failureBefore);
    const denialBefore = server.stats();
    await graphqlSustainedCycle(server, fixture, 'depth-denial', tenant);
    assert.equal(server.stats().businessStatements, denialBefore.businessStatements);
    assert.equal(server.stats().callbacks, denialBefore.callbacks);
  }
  assert.equal(
    receipts[0] === receipts[1],
    false,
    'Identical idempotency keys must not cross tenants',
  );
  const privateField = await graphqlSustainedRequest(server, fixture, {
    query: '{ customers(first:1) { id privateNote } }',
  });
  assert.ok(privateField.body.errors?.length);
  assert.equal(server.stats().privateReads, 0);
  const before = server.stats();
  const forged = await graphqlSustainedRequest(
    server,
    fixture,
    { query: graphqlSustainedDocuments.simple },
    { token: fixture.invalidToken },
  );
  assert.equal(forged.status, 401);
  const readOnly = await graphqlSustainedRequest(
    server,
    fixture,
    {
      query: graphqlSustainedDocuments.mutation,
      variables: { key: '00000000-0000-4000-8000-000000000000' },
    },
    { token: fixture.readOnlyToken },
  );
  assert.ok(readOnly.body.errors?.length);
  assert.equal(server.stats().businessStatements, before.businessStatements);
  assert.equal(server.stats().privateReads, 0);
  if (server.protocol === 'https') {
    await assert.rejects(
      graphqlSustainedRequest(
        server,
        fixture,
        { query: graphqlSustainedDocuments.simple },
        { wrongName: true },
      ),
      { code: 'ERR_TLS_CERT_ALTNAME_INVALID' },
    );
    await assert.rejects(
      graphqlSustainedRequest(
        server,
        fixture,
        { query: graphqlSustainedDocuments.simple },
        { untrusted: true },
      ),
      (error) =>
        [
          'DEPTH_ZERO_SELF_SIGNED_CERT',
          'SELF_SIGNED_CERT_IN_CHAIN',
          'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
        ].includes(error.code),
    );
    await graphqlSustainedCycle(server, fixture, 'simple-query');
  }
  return {
    realSignatureAdmission: true,
    actualHundredParentSqlStatements: 2,
    tenantsVerified: 2,
    durableMutationOnceWithExplicitRetry: true,
    applicationFailureBeforeSql: true,
    depthDeniedBeforeResolversAndSql: true,
    readOnlyMutationDenied: true,
    tls:
      server.protocol === 'https'
        ? { hostnameVerified: true, untrustedRejected: true, wrongNameRejected: true }
        : null,
    client: server.clientSnapshot(),
  };
}

export async function runGraphqlSustainedWorker(input) {
  let server,
    raw,
    stop,
    resource = null,
    rawArtifact,
    verification,
    warmup,
    measured,
    instrumentation;
  let stage = 'setup',
    outcome;
  try {
    server = await createGraphqlSustainedServer(input.fixture, input.mode, input);
    stage = 'verification';
    verification = await verifyGraphqlSustained(server, input.fixture);
    const before = server.stats(),
      requestsPerOperation = input.scenario === 'mutation' ? 2 : 1;
    server.resetClientObservations();
    stage = 'warmup';
    warmup = await graphqlSustainedOffers(
      (_index, tenant) => graphqlSustainedCycle(server, input.fixture, input.scenario, tenant),
      {
        rate: input.rate,
        seconds: input.warmupSeconds,
        concurrency: input.concurrency,
        load: input.load ?? 'open',
        maxObservations: input.maxObservations,
      },
    );
    warmup.client = server.clientSnapshot();
    assert.equal(warmup.errors + warmup.schedulingDrops + warmup.saturationDrops, 0);
    assert.equal(warmup.client.inFlight + warmup.client.errors + warmup.client.peakAgentQueued, 0);
    assert.equal(warmup.client.started, warmup.completed * requestsPerOperation);
    assert.equal(warmup.client.completed, warmup.client.started);
    server.resetClientObservations();
    const beforeMeasurement = server.stats();
    if (input.measuredSeconds > 0) {
      raw = await createGraphqlRawWriter(input.rawPath, input.maxRawBytes);
      stop = observeSessionsParent();
    }
    stage = 'measurement';
    measured = await graphqlSustainedOffers(
      (_index, tenant) => graphqlSustainedCycle(server, input.fixture, input.scenario, tenant),
      {
        rate: input.rate,
        seconds: input.measuredSeconds,
        concurrency: input.concurrency,
        load: input.load ?? 'open',
        maxObservations: input.maxObservations,
      },
      raw,
    );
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
    const after = server.stats(),
      completed = warmup.completed + measured.completed,
      perOperationStatements = {
        'simple-query': 0,
        'nested-loader': 2,
        mutation: 3,
        'depth-denial': 0,
      }[input.scenario];
    assert.equal(warmup.errors + measured.errors, 0);
    assert.equal(
      after.businessStatements - before.businessStatements,
      completed * perOperationStatements,
    );
    assert.equal(after.privateReads, 0);
    assert.equal(after.client.configuredMaxSockets, input.concurrency);
    assert.equal(after.client.started, measured.completed * requestsPerOperation);
    assert.equal(after.client.completed, after.client.started);
    assert.equal(after.client.inFlight + after.client.errors + after.client.peakAgentQueued, 0);
    assert.ok(after.client.peakInFlight <= input.concurrency);
    assert.equal(
      warmup.schedulingDrops +
        warmup.saturationDrops +
        measured.schedulingDrops +
        measured.saturationDrops,
      0,
      'Matched GraphQL offers must not disappear',
    );
    stage = 'instrumentation';
    instrumentation = await server.complete();
    assert.equal(instrumentation.logFailure, false);
    for (const [name, value] of Object.entries(instrumentation.telemetry ?? {}))
      if (['droppedSpans', 'droppedMetrics', 'exportFailures', 'activeSpans'].includes(name))
        assert.equal(value, 0, name);
    for (const [name, value] of Object.entries(instrumentation.meter ?? {}))
      if (['dropped', 'failedExports'].includes(name)) assert.equal(value, 0, name);
    stage = 'complete';
    outcome = {
      ok: true,
      report: {
        mode: input.mode,
        scenarioId: input.scenario,
        protocol: input.protocol,
        verification,
        warmup,
        measurement: {
          ...measured,
          client: after.client,
          businessStatements: after.businessStatements - beforeMeasurement.businessStatements,
          resolverCallbacks: after.callbacks - beforeMeasurement.callbacks,
          expectedGraphqlRejectionResponses:
            input.scenario === 'depth-denial' ? measured.completed : 0,
          httpStatuses: Object.fromEntries(
            Object.entries(after.statuses).map(([status, count]) => [
              status,
              count - (beforeMeasurement.statuses[status] ?? 0),
            ]),
          ),
        },
        resource,
        rawArtifact,
        instrumentation,
        observed: after,
        workloadBusinessStatements: after.businessStatements - before.businessStatements,
        expectedNewReceipts: 2 + (input.scenario === 'mutation' ? completed : 0),
        classification: input.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: input.kind === 'measure',
        timed: Boolean(rawArtifact?.count || resource?.elapsedMs > 0),
        releaseGate: false,
      },
    };
  } catch (error) {
    // These are point-in-time counters, not acceptance of an incomplete profile.
    let failedInstrumentation = instrumentation;
    if (failedInstrumentation === undefined)
      try {
        failedInstrumentation = server?.instrumentationSnapshot();
      } catch {
        // An unavailable snapshot stays unknown instead of becoming zero loss.
      }
    if (stop) {
      const finish = stop;
      resource = await finish.finishAsync();
    }
    if (raw) {
      const writer = raw;
      rawArtifact = await writer.close();
    }
    outcome = {
      ok: false,
      report: {
        mode: input.mode,
        stage,
        classification: input.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: input.kind === 'measure',
        timed: Boolean(rawArtifact?.count || resource?.elapsedMs > 0),
        errorCode: [
          'ERR_ASSERTION',
          'ETIMEDOUT',
          'EK_TIMEOUT',
          'EK_DATABASE_CONNECT',
          'EK_BACKEND_UNAVAILABLE',
          'EK_TENANT_UNVERIFIED',
          'ERR_BENCHMARK_CAPACITY',
        ].includes(error?.code)
          ? error.code
          : 'other',
        verification,
        warmup,
        measurement: measured,
        resource,
        rawArtifact,
        instrumentation: failedInstrumentation ?? null,
        observed: server?.stats(),
        releaseGate: false,
      },
    };
  } finally {
    try {
      await server?.close();
    } catch {
      outcome = {
        ok: false,
        report: {
          ...outcome?.report,
          stage: outcome?.ok === false ? outcome.report.stage : 'cleanup',
          cleanupFailed: true,
          releaseGate: false,
        },
      };
    }
  }
  return outcome;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.once('message', async (input) => {
    let result;
    try {
      result = await runGraphqlSustainedWorker(input);
    } catch {
      result = { ok: false, report: { stage: 'cleanup', releaseGate: false } };
    }
    process.send(result, () => process.disconnect());
  });
}

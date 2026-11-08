// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { request } from 'node:https';
import { routingCapabilitiesRequest } from './routing-capabilities-workload.mjs';

/** Native event observation is independent of the workload/client/SDK counters and changes no handlers. */
export function observeCapabilityHttp(server) {
  const sockets = new Set(),
    changes = new EventEmitter(),
    statuses = {};
  let started = 0,
    finished = 0,
    active = 0,
    aborted = 0,
    peakActive = 0,
    peakSockets = 0,
    entityBytes = 0,
    entityLengthUnavailable = 0;
  const tls = (socket) => {
    sockets.add(socket);
    peakSockets = Math.max(peakSockets, sockets.size);
    socket.once('close', () => {
      sockets.delete(socket);
      changes.emit('retired');
    });
  };
  const incoming = (_request, response) => {
    started++;
    active++;
    peakActive = Math.max(peakActive, active);
    let settled = false;
    const end = (complete) => {
      if (settled) return;
      settled = true;
      active--;
      if (!complete) {
        aborted++;
        return;
      }
      finished++;
      statuses[response.statusCode] = (statuses[response.statusCode] ?? 0) + 1;
      const header = response.getHeader('content-length'),
        size = Number(header);
      if (header !== undefined && Number.isSafeInteger(size) && size >= 0) entityBytes += size;
      else entityLengthUnavailable++;
    };
    response.once('finish', () => end(true));
    response.once('close', () => end(response.writableFinished));
  };
  server.on('request', incoming);
  server.on('secureConnection', tls);
  return {
    snapshot: () => ({
      started,
      finished,
      active,
      aborted,
      peakActive,
      peakSockets,
      physicalSockets: sockets.size,
      statuses: { ...statuses },
      entityBytes: entityLengthUnavailable ? null : entityBytes,
      responsesWithoutObservedEntityLength: entityLengthUnavailable,
    }),
    async retired() {
      while (sockets.size) await once(changes, 'retired', { signal: AbortSignal.timeout(5000) });
      assert.equal(active, 0);
    },
    detach() {
      server.off('request', incoming);
      server.off('secureConnection', tls);
      assert.equal(sockets.size, 0);
    },
  };
}

export async function capabilityResponse(
  service,
  fixture,
  options = {},
  expected = service.expected,
) {
  const response = await routingCapabilitiesRequest(service, fixture, options);
  assert.equal(response.status, 200);
  assert.equal(response.headers['cache-control'], 'private, no-store');
  assert.match(response.headers.vary, /Authorization/i);
  assert.deepEqual(response.body, {
    schemaVersion: '1.0.0',
    revision: service.registry.revision,
    activationGeneration: service.registry.activationGeneration,
    capabilities: expected,
  });
  return response;
}

async function refuseTls(service, fixture, wrongName) {
  let outgoing;
  const closed = new Promise((resolve) => {
    outgoing = request(service.api.address() + '/api/tenant/capabilities', {
      agent: false,
      ca: wrongName ? Buffer.from(fixture.ca, 'base64') : [],
      servername: wrongName ? 'wrong.invalid' : 'localhost',
      rejectUnauthorized: true,
      signal: AbortSignal.timeout(5000),
    });
    outgoing.once('close', resolve);
  });
  try {
    await assert.rejects(
      new Promise((resolve, reject) => {
        outgoing.once('response', resolve);
        outgoing.once('error', reject);
        outgoing.end();
      }),
      (error) =>
        wrongName
          ? error.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
          : [
              'DEPTH_ZERO_SELF_SIGNED_CERT',
              'SELF_SIGNED_CERT_IN_CHAIN',
              'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
            ].includes(error.code),
    );
  } finally {
    outgoing.destroy();
    await closed;
  }
}

export async function verifyCapabilityControls(
  service,
  overflow,
  fixture,
  observer,
  overflowObserver,
) {
  const before = service.stats();
  let requests = 0,
    authenticatedBytes = 0;
  authenticatedBytes += (await capabilityResponse(service, fixture)).bytes;
  requests++;
  authenticatedBytes += (
    await capabilityResponse(service, fixture, { token: fixture.otherToken }, [
      {
        operationId: service.registry.operations[0].id,
        method: service.registry.operations[0].method,
        path: service.registry.operations[0].path,
        label: service.registry.operations[0].label,
      },
    ])
  ).bytes;
  requests++;
  for (const token of [fixture.emptyToken, fixture.unscopedToken]) {
    authenticatedBytes += (await capabilityResponse(service, fixture, { token }, [])).bytes;
    requests++;
  }
  for (const token of ['', fixture.invalidToken, fixture.foreignToken]) {
    assert.equal((await routingCapabilitiesRequest(service, fixture, { token })).status, 401);
    requests++;
  }
  for (const query of ['?limit=1', '?tenant=' + fixture.otherTenant]) {
    const response = await routingCapabilitiesRequest(service, fixture, { query });
    assert.equal(response.status, 400);
    authenticatedBytes += response.bytes;
    requests++;
  }
  const denied = await routingCapabilitiesRequest(overflow, fixture);
  assert.equal(denied.status, 503);
  assert.match(JSON.stringify(denied.body), /EK_TCAP_LIMIT_EXCEEDED/);
  assert.equal(Object.hasOwn(denied.body, 'capabilities'), false);
  await refuseTls(service, fixture, false);
  await refuseTls(service, fixture, true);
  await observer.retired();
  await overflowObserver.retired();
  assert.deepEqual(service.stats(), before);
  assert.ok(Object.values(overflow.stats()).every((value) => value === 0));
  assert.equal(observer.snapshot().finished, requests);
  assert.equal(overflowObserver.snapshot().finished, 1);
  return {
    mainHttpRequests: requests,
    mainAuthenticatedRequests: 6,
    mainAuthenticatedBytes: authenticatedBytes,
    overflowHttpRequests: 1,
    overflowAuthenticatedRequests: 1,
    overflowAuthenticatedBytes: denied.bytes,
    wrongNameAndUntrustedCaRejected: true,
    completeLists: true,
    overflowStatus: 503,
    noBusinessEffects: true,
  };
}

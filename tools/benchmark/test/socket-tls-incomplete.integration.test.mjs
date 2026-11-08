// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import net from 'node:net';
import tls from 'node:tls';
import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { createApplication } from '@arkenivajs/core';
import { socketPlugin, SOCKET_CAPABILITY } from '@arkenivajs/socket';
import { createHttpTlsFixture } from '../http-tls.mjs';

async function waitForState(check, failures) {
  const deadline = performance.now() + 5000;
  do {
    if (failures.length) throw failures[0];
    if (check()) return;
    await delay(5);
  } while (performance.now() < deadline);
  throw new Error('The owned TLS handshake did not reach its expected state before the deadline');
}

test(
  'Silent and partial TLS clients consume admission until timeout and retire during drain',
  { timeout: 15000, skip: process.env.ARKENIVA_SOCKET_TLS_INCOMPLETE_DISPOSABLE !== '1' },
  async (t) => {
    const failures = [],
      clients = [],
      payload = Buffer.from([11, 22, 33]);
    let app,
      identity,
      ca,
      entered = 0,
      verifiedHandshakes = 0;
    // A TLS record announces more bytes than are sent; no ClientHello is completed.
    const partialRecord = Buffer.from([0x16, 0x03, 0x03, 0x00, 0x40, 0x01]);
    const recordClient = (socket) => {
      const record = { socket, closed: false, connected: false, bytes: 0, chunks: [], errors: [] };
      record.done = new Promise((resolve) =>
        socket.once('close', () => {
          record.closed = true;
          resolve();
        }),
      );
      socket.on('error', (error) => record.errors.push(error.code));
      socket.on('data', (chunk) => {
        record.bytes += chunk.length;
        if (record.bytes > payload.length) {
          failures.push(new Error('An incomplete or healthy TLS client received excess bytes'));
          socket.destroy();
        } else record.chunks.push(Buffer.from(chunk));
      });
      clients.push(record);
      return record;
    };
    const incomplete = (port, partial) => {
      const socket = net.createConnection({ host: '127.0.0.1', port }),
        record = recordClient(socket);
      record.partial = partial;
      socket.once('connect', () => {
        record.connected = true;
        if (partial) socket.write(partialRecord);
      });
      return record;
    };
    const healthy = async (port) => {
      const socket = tls.connect({
        host: '127.0.0.1',
        port,
        servername: 'localhost',
        ca,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
      });
      const record = recordClient(socket);
      socket.once('secureConnect', () => {
        record.connected = true;
        try {
          assert.equal(socket.authorized, true);
          assert.equal(socket.getProtocol(), 'TLSv1.3');
          assert.equal(socket.isSessionReused(), false);
          verifiedHandshakes++;
          socket.end(payload);
        } catch (error) {
          failures.push(error);
          socket.destroy();
        }
      });
      await record.done;
      assert.deepEqual(record.errors, []);
      assert.deepEqual(Buffer.concat(record.chunks), payload);
    };
    try {
      identity = await createHttpTlsFixture();
      ca = await readFile(identity.certificateFile);
      app = await createApplication({
        service: { name: 'tls-incomplete-admission', version: '1.0.0', environment: 'test' },
        plugins: [socketPlugin()],
      });
      await app.start();
      const service = app.resolve(SOCKET_CAPABILITY),
        settings = {
          name: 'owned-incomplete',
          port: 0,
          maxConnections: 32,
          idleTimeoutMs: 5000,
          handshakeTimeoutMs: 1000,
          maxPendingWriteBytes: 16,
          shutdownTimeoutMs: 1000,
          tls: {
            certificateFile: identity.certificateFile,
            privateKeyFile: identity.privateKeyFile,
            minVersion: 'TLSv1.3',
          },
        },
        handler = async (peer) => {
          entered++;
          try {
            const chunks = [];
            let received = 0;
            for await (const chunk of peer.chunks()) {
              received += chunk.length;
              assert.ok(received <= payload.length);
              chunks.push(Buffer.from(chunk));
            }
            assert.deepEqual(Buffer.concat(chunks), payload);
            await peer.send(payload);
            await peer.end();
          } catch (error) {
            failures.push(error);
            throw error;
          }
        },
        listener = service.createTlsServer(settings, handler),
        independent = service.createTlsServer({ ...settings, name: 'owned-independent' }, handler);
      await listener.start();
      await independent.start();
      const port = listener.boundAddress.network.port;
      const held = Array.from({ length: 32 }, (_, index) => incomplete(port, index % 2 === 1));
      await waitForState(
        () => held.every((client) => client.connected) && listener.stats().activeConnections === 32,
        failures,
      );
      assert.equal(entered, 0);
      assert.equal(listener.stats().acceptedConnections, 32);
      const refused = Array.from({ length: 8 }, () => incomplete(port, false));
      await Promise.all(refused.map((client) => client.done));
      assert.equal(listener.stats().rejectedConnections, 8);
      assert.equal(listener.stats().activeConnections, 32);
      assert.equal(entered, 0);
      await healthy(independent.boundAddress.network.port);
      assert.equal(independent.stats().receivedApplicationBytes, 3);
      assert.equal(independent.stats().sentApplicationBytes, 3);
      await Promise.all(held.map((client) => client.done));
      await waitForState(() => listener.stats().activeConnections === 0, failures);
      assert.equal(entered, 1);
      assert.ok([...held, ...refused].every((client) => client.bytes === 0));
      const expired = listener.stats();
      assert.equal(expired.errors, 40);
      assert.equal(expired.receivedApplicationBytes, 0);
      assert.equal(expired.sentApplicationBytes, 0);
      await healthy(port);
      await waitForState(() => listener.stats().activeConnections === 0, failures);
      assert.equal(entered, 2);
      assert.equal(listener.stats().acceptedConnections, 33);
      assert.equal(listener.stats().receivedApplicationBytes, 3);
      assert.equal(listener.stats().sentApplicationBytes, 3);

      const draining = Array.from({ length: 16 }, (_, index) => incomplete(port, index % 2 === 1));
      await waitForState(
        () =>
          draining.every((client) => client.connected) && listener.stats().activeConnections === 16,
        failures,
      );
      const stopping = listener.stop({ timeoutMs: 500 });
      assert.equal(listener.state, 'DRAINING');
      assert.equal(listener.stop({ timeoutMs: 500 }), stopping);
      await stopping;
      await Promise.all(draining.map((client) => client.done));
      await waitForState(() => listener.stats().activeConnections === 0, failures);
      assert.equal(listener.state, 'CLOSED');
      assert.equal(entered, 2);
      assert.ok(draining.every((client) => client.bytes === 0));
      assert.equal(listener.stats().acceptedConnections, 49);
      assert.equal(listener.stats().rejectedConnections, 8);
      assert.equal(listener.stats().receivedApplicationBytes, 3);
      assert.equal(listener.stats().sentApplicationBytes, 3);
      await listener.stop();
      await independent.stop();
      assert.equal(independent.stats().activeConnections, 0);
      assert.equal(independent.stats().errors, 0);
      assert.equal(verifiedHandshakes, 2);
      assert.deepEqual(failures, []);
      t.diagnostic(
        JSON.stringify({
          heldIncompleteHandshakes: held.length,
          silentClients: 16,
          partialRecordClients: 16,
          admissionRefusals: refused.length,
          expiredNativeClients: held.filter((client) => client.closed).length,
          expectedErrorsAfterTimeoutsAndRefusals: expired.errors,
          drainedIncompleteClients: draining.length,
          verifiedFreshTls13Handshakes: verifiedHandshakes,
          applicationHandlerCalls: entered,
          incompleteClientsApplicationBytes: 0,
          originalApplicationBytesPerDirection: 3,
          independentApplicationBytesPerDirection: 3,
          nativeClientClosures: clients.filter((client) => client.closed).length,
          activeOwnersAfterDrain: listener.stats().activeConnections,
          originalListenerRecovered: true,
          independentListenerHealthy: true,
          releaseGate: false,
        }),
      );
    } finally {
      try {
        for (const client of clients) client.socket.destroy();
        await Promise.all(clients.map((client) => client.done));
        await app?.stop({ timeoutMs: 1000 });
      } finally {
        await identity?.close();
      }
    }
    assert.ok(clients.every((client) => client.closed));
  },
);

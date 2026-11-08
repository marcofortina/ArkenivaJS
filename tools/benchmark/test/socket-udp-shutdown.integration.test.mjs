// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { createApplication, KitError } from '@arkenivajs/core';
import { socketPlugin, SOCKET_CAPABILITY } from '@arkenivajs/socket';

const code = (expected) => (error) => error instanceof KitError && error.code === expected;
const nativeUdpOwners = () =>
  process.getActiveResourcesInfo().filter((kind) => kind === 'UDPWrap').length;

async function closeNativeClient(client) {
  if (!client) return false;
  try {
    await new Promise((resolve) => client.close(resolve));
    return true;
  } catch (error) {
    if (error.code === 'ERR_SOCKET_DGRAM_NOT_RUNNING') return false;
    throw error;
  }
}

async function waitForState(check, failures) {
  const deadline = performance.now() + 5000;
  do {
    if (failures.length) throw failures[0];
    if (check()) return;
    await delay(5);
  } while (performance.now() < deadline);
  throw new Error('The owned UDP lifecycle did not reach its expected state before the deadline');
}

for (const [family, host] of [
  ['udp4', '127.0.0.1'],
  ['udp6', '::1'],
])
  test(
    `${family} retires a timed-out endpoint and rejects stale callbacks after same-port replacement`,
    { timeout: 10000, skip: process.env.ARKENIVA_SOCKET_UDP_SHUTDOWN_DISPOSABLE !== '1' },
    async (t) => {
      assert.equal(nativeUdpOwners(), 0);
      const failures = [],
        replies = [],
        activeBytes = Buffer.from([1, 2, 3, 4]),
        queuedBytes = Buffer.from([5, 6, 7, 8]),
        fresh = [Buffer.from([9, 10, 11, 12]), Buffer.from([13, 14, 15, 16])];
      let client,
        app,
        release,
        original,
        originalCalls = 0,
        originalFinished = false,
        replacementCalls = 0,
        clientClosed;
      const gate = new Promise((resolve) => {
        release = resolve;
      });
      try {
        try {
          client = dgram.createSocket(family);
          const listening = once(client, 'listening');
          client.bind(0, host);
          await listening;
        } catch (error) {
          if (
            family === 'udp6' &&
            ['EAFNOSUPPORT', 'EPROTONOSUPPORT', 'EADDRNOTAVAIL'].includes(error.code)
          ) {
            t.skip('Native UDP6 loopback is unavailable; shutdown remains unverified');
            return;
          }
          throw error;
        }
        assert.equal(nativeUdpOwners(), 1);
        client.on('error', (error) => failures.push(error));
        client.on('message', (bytes, remote) =>
          replies.push({ bytes: Buffer.from(bytes), port: remote.port, address: remote.address }),
        );
        const send = async (port, bytes) =>
          new Promise((resolve, reject) =>
            client.send(bytes, port, host, (error) => (error ? reject(error) : resolve())),
          );
        app = await createApplication({
          service: { name: 'udp-forced-shutdown', version: '1.0.0', environment: 'test' },
          plugins: [socketPlugin()],
        });
        await app.start();
        const sockets = app.resolve(SOCKET_CAPABILITY),
          settings = {
            name: 'owned-original',
            family,
            host,
            port: 0,
            maxConcurrentHandlers: 1,
            maxQueuedDatagrams: 1,
            maxDatagramBytes: 4,
            maxReplyBytes: 4,
            maxReplyAmplificationFactor: 1,
            shutdownTimeoutMs: 1000,
          },
          listener = sockets.createUdpServer(settings, async (datagram, server) => {
            originalCalls++;
            original = datagram;
            try {
              assert.deepEqual(Buffer.from(datagram.bytes), activeBytes);
              await gate;
              await assert.rejects(
                server.reply(datagram, datagram.bytes),
                code('EK_SOCKET_CLOSED'),
              );
            } catch (error) {
              failures.push(error);
              throw error;
            } finally {
              originalFinished = true;
            }
          });
        await listener.start();
        assert.equal(nativeUdpOwners(), 2);
        const binding = listener.boundAddress,
          port = binding.network.port;
        await send(port, activeBytes);
        await waitForState(() => originalCalls === 1, failures);
        await send(port, queuedBytes);
        await waitForState(() => listener.stats().receivedApplicationBytes === 8, failures);
        assert.equal(originalCalls, 1);
        assert.equal(listener.stats().droppedDatagrams, 0);

        const stopping = listener.stop({ timeoutMs: 50 });
        void stopping.catch(() => undefined);
        assert.equal(listener.state, 'DRAINING');
        assert.equal(listener.stop({ timeoutMs: 50 }), stopping);
        await waitForState(() => listener.stats().droppedDatagrams === 1, failures);
        await assert.rejects(stopping, code('EK_TIMEOUT'));
        await setImmediate();
        await waitForState(() => nativeUdpOwners() === 1, failures);
        assert.equal(listener.state, 'CLOSED');
        assert.equal(originalFinished, false);
        assert.equal(replies.length, 0);

        const replacement = sockets.createUdpServer(
          { ...settings, name: 'owned-replacement', port },
          async (datagram, server) => {
            replacementCalls++;
            try {
              await server.reply(datagram, datagram.bytes);
            } catch (error) {
              failures.push(error);
              throw error;
            }
          },
        );
        await replacement.start();
        assert.deepEqual(replacement.boundAddress, binding);
        assert.equal(nativeUdpOwners(), 2);
        await assert.rejects(replacement.reply(original, activeBytes), code('EK_SOCKET_DATAGRAM'));
        await assert.rejects(listener.reply(original, new Uint8Array()), code('EK_SOCKET_CLOSED'));

        // The replacement serves native traffic while the original application callback is still held.
        await send(port, fresh[0]);
        await waitForState(() => replacementCalls === 1 && replies.length === 1, failures);
        assert.equal(originalFinished, false);
        release();
        await waitForState(() => originalFinished, failures);
        await setImmediate();
        await assert.rejects(
          listener.reply(original, new Uint8Array()),
          code('EK_SOCKET_DATAGRAM'),
        );
        await send(port, fresh[1]);
        await waitForState(() => replacementCalls === 2 && replies.length === 2, failures);
        assert.deepEqual(
          replies,
          fresh.map((bytes) => ({ bytes, port, address: host })),
        );
        const oldStats = listener.stats(),
          newStats = replacement.stats();
        assert.equal(originalCalls, 1);
        assert.equal(oldStats.receivedApplicationBytes, 8);
        assert.equal(oldStats.sentApplicationBytes, 0);
        assert.equal(oldStats.droppedDatagrams, 1);
        assert.equal(oldStats.errors, 0);
        assert.equal(newStats.receivedApplicationBytes, 8);
        assert.equal(newStats.sentApplicationBytes, 8);
        assert.equal(newStats.droppedDatagrams, 0);
        assert.equal(newStats.errors, 0);
        await replacement.stop();
        await setImmediate();
        await waitForState(() => nativeUdpOwners() === 1, failures);
        await listener.stop();
        assert.equal(replacement.state, 'CLOSED');
        assert.deepEqual(failures, []);
        t.diagnostic(
          JSON.stringify({
            family,
            expectedTimeouts: 1,
            originalHandlers: originalCalls,
            queuedDropsOnStop: oldStats.droppedDatagrams,
            originalReceivedBytes: oldStats.receivedApplicationBytes,
            staleReplyBytesSent: oldStats.sentApplicationBytes,
            replacementCalls,
            replacementReceivedBytes: newStats.receivedApplicationBytes,
            replacementSentBytes: newStats.sentApplicationBytes,
            sameBindingReused: true,
            nativeOwnersAfterForcedClose: 1,
            nativeOwnersAfterReplacementClose: nativeUdpOwners(),
            releaseGate: false,
          }),
        );
      } finally {
        release();
        try {
          await app?.stop({ timeoutMs: 1000 });
        } finally {
          clientClosed = await closeNativeClient(client);
          await setImmediate();
          // The close callback may precede the native async-resource destruction phase.
          await waitForState(() => nativeUdpOwners() === 0, []);
          assert.equal(nativeUdpOwners(), 0);
        }
      }
      assert.equal(clientClosed, true);
      t.diagnostic(
        JSON.stringify({
          family,
          nativeClientClosed: clientClosed,
          nativeOwnersAfterClientClose: nativeUdpOwners(),
          releaseGate: false,
        }),
      );
    },
  );

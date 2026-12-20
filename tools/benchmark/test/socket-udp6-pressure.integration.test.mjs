// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import test from 'node:test';
import dgram from 'node:dgram';
import { EventEmitter, once } from 'node:events';
import { COMPONENTS, createApplication } from '@arkenivajs/core';

import { socketPlugin, SOCKET_CAPABILITY } from '@arkenivajs/socket';

function gate() {
  let release;
  const promise = new Promise((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

async function hasNativeUdp6Loopback() {
  let probe,
    available = false,
    failure;
  try {
    probe = dgram.createSocket('udp6');
    await new Promise((resolve, reject) => {
      probe.once('error', reject);
      probe.bind(0, '::1', resolve);
    });
    available = true;
  } catch (error) {
    if (!['EAFNOSUPPORT', 'EPROTONOSUPPORT', 'EADDRNOTAVAIL'].includes(error.code)) failure = error;
  } finally {
    if (probe) {
      try {
        await new Promise((resolve) => probe.close(resolve));
      } catch (error) {
        if (error.code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') failure ??= error;
      }
    }
  }
  if (failure) throw failure;
  return available;
}

test(
  'Independent UDP6 senders preserve bounded admission, native reply origins and overload recovery',
  { timeout: 10000, skip: process.env.ARKENIVA_SOCKET_UDP6_DISPOSABLE !== '1' },
  async (t) => {
    if (!(await hasNativeUdp6Loopback())) {
      t.skip('Native UDP6 loopback is unavailable; IPv6 pressure remains unverified');
      return;
    }
    const changes = new EventEmitter(),
      deadline = AbortSignal.timeout(5000),
      first = gate(),
      second = gate(),
      clients = Array.from({ length: 9 }, () => dgram.createSocket('udp6')),
      payloads = clients.map((_, index) => Buffer.from([index, 101, 0, 255])),
      replies = clients.map(() => []),
      failures = [];
    let receivedBytes = 0,
      drops = 0,
      completed = 0,
      active = 0,
      maximumActive = 0,
      closedSenders = 0;
    const admitted = [];
    const changed = () => changes.emit('progress');
    // These public observer callbacks form barriers for actual native events, not send acknowledgements.
    const trace = {
        withoutScope: (work) => work(),
        async measure(_name, work) {
          return work();
        },
        async withSpan(_name, work) {
          return work();
        },
        addCounter(name, value, attributes) {
          if (
            name === 'arkenivajs.socket.payload.received' &&
            attributes?.['network.transport'] === 'udp'
          )
            receivedBytes += value;
          if (name === 'arkenivajs.socket.udp.dropped' && attributes?.['outcome'] === 'capacity')
            drops += value;
          changed();
        },
        recordHistogram(name) {
          if (name === 'arkenivajs.socket.operation.duration') completed++;
          changed();
        },
        setGauge() {},
        async flush() {},
      },
      observer = {
        id: 'udp-pressure-observer',
        version: '1.0.0',
        capabilities: new Set(['telemetry']),
        init(context) {
          context.provide(COMPONENTS.telemetry, trace);
        },
        close() {},
      },
      app = await createApplication({
        service: { name: 'udp-many-senders', version: '1.0.0', environment: 'test' },
        plugins: [socketPlugin(), observer],
      });
    function waitFor(predicate) {
      return new Promise((resolve, reject) => {
        const cleanup = () => {
            changes.off('progress', check);
            deadline.removeEventListener('abort', abort);
          },
          abort = () => {
            cleanup();
            reject(new Error('The bounded native UDP pressure fixture exceeded its deadline'));
          },
          check = () => {
            if (failures.length) {
              cleanup();
              reject(failures[0]);
            } else if (predicate()) {
              cleanup();
              resolve();
            }
          };
        changes.on('progress', check);
        deadline.addEventListener('abort', abort, { once: true });
        if (deadline.aborted) abort();
        else check();
      });
    }
    try {
      for (const [index, client] of clients.entries()) {
        client.on('error', (error) => {
          failures.push(error);
          changed();
        });
        client.on('message', (bytes, remote) => {
          replies[index].push({
            bytes: Buffer.from(bytes),
            port: remote.port,
            address: remote.address,
          });
          changed();
        });
        const listening = once(client, 'listening', { signal: deadline });
        client.bind(0, '::1');
        await listening;
      }
      assert.equal(new Set(clients.map((client) => client.address().port)).size, clients.length);
      await app.start();
      const listener = app.resolve(SOCKET_CAPABILITY).createUdpServer(
        {
          name: 'global-pressure',
          family: 'udp6',
          host: '::1',
          port: 0,
          maxConcurrentHandlers: 1,
          maxQueuedDatagrams: 1,
          maxDatagramBytes: 4,
          maxReplyBytes: 4,
          maxReplyAmplificationFactor: 1,
        },
        async (datagram, server) => {
          active++;
          maximumActive = Math.max(maximumActive, active);
          const sender = datagram.bytes[0];
          admitted.push({ sender, port: datagram.remote.port });
          changed();
          try {
            assert.deepEqual(Buffer.from(datagram.bytes), payloads[sender]);
            assert.equal(datagram.remote.port, clients[sender].address().port);
            assert.equal(datagram.remote.address, '::1');
            assert.equal(datagram.remote.family, 'IPv6');
            if (sender === 0) await first.promise;
            if (sender === 1) await second.promise;
            await server.reply(datagram, datagram.bytes);
          } catch (error) {
            failures.push(error);
            throw error;
          } finally {
            active--;
            changed();
          }
        },
      );
      await listener.start();
      const port = listener.boundAddress.network.port;
      const send = async (index) => {
        await new Promise((resolve, reject) => {
          clients[index].send(payloads[index], port, '::1', (error) =>
            error ? reject(error) : resolve(),
          );
        });
      };
      await send(0);
      await waitFor(() => admitted.length === 1);
      await send(1);
      await waitFor(() => receivedBytes === 8);
      assert.equal(admitted.length, 1);
      assert.equal(drops, 0);

      await Promise.all([2, 3, 4, 5, 6, 7].map(send));
      await waitFor(() => drops === 6);
      assert.equal(receivedBytes, 32);
      assert.equal(listener.stats().receivedApplicationBytes, 32);
      assert.equal(listener.stats().droppedDatagrams, 6);
      assert.equal(admitted.length, 1);
      assert.equal(active, 1);
      // Eight observed datagrams minus six local drops and one started handler leaves one queued.
      assert.equal(receivedBytes / 4 - drops - admitted.length, 1);
      assert.ok(replies.every((values) => values.length === 0));

      first.release();
      await waitFor(() => admitted.length === 2 && replies[0].length === 1);
      assert.equal(active, 1);
      assert.equal(maximumActive, 1);
      assert.equal(replies[1].length, 0);
      second.release();
      await waitFor(() => completed === 2 && replies[1].length === 1);
      assert.equal(active, 0);

      await send(8);
      await waitFor(() => completed === 3 && replies[8].length === 1);
      await listener.stop({ timeoutMs: 1000 });
      assert.equal(listener.state, 'CLOSED');
      assert.equal(maximumActive, 1);
      assert.equal(active, 0);
      assert.deepEqual(
        admitted,
        [0, 1, 8].map((sender) => ({ sender, port: clients[sender].address().port })),
      );
      for (const [index, values] of replies.entries()) {
        assert.deepEqual(
          values,
          [0, 1, 8].includes(index) ? [{ bytes: payloads[index], port, address: '::1' }] : [],
        );
      }
      assert.equal(listener.stats().receivedApplicationBytes, 36);
      assert.equal(listener.stats().sentApplicationBytes, 12);
      assert.equal(listener.stats().droppedDatagrams, 6);
      assert.equal(listener.stats().errors, 0);
      assert.deepEqual(failures, []);
    } finally {
      first.release();
      second.release();
      try {
        await app.stop({ timeoutMs: 1000 });
      } finally {
        await Promise.all(
          clients.map(async (client) => {
            try {
              await new Promise((resolve) =>
                client.close(() => {
                  closedSenders++;
                  resolve();
                }),
              );
            } catch (error) {
              if (error.code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') throw error;
            }
          }),
        );
      }
    }
    assert.equal(closedSenders, 9);
    t.diagnostic(
      JSON.stringify({
        family: 'udp6',
        independentSenders: 9,
        closedSenders,
        receivedApplicationBytes: receivedBytes,
        sentApplicationBytes: 12,
        localDrops: drops,
        maximumActiveHandlers: maximumActive,
        inferredQueuedDuringHold: 1,
        completedHandlers: completed,
        successfulReplyOrigins: 3,
        nativeLoopbackProbeClosed: true,
        releaseGate: false,
      }),
    );
  },
);

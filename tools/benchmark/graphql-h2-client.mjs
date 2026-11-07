// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { connect as connectTls } from 'node:tls';
import { connect as connectHttp2, constants } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { performance } from 'node:perf_hooks';

const safeCodes = new Set([
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'ABORT_ERR',
  'ERR_ASSERTION',
  'ETIMEDOUT',
]);
function safeFailure(error) {
  return Object.assign(new Error('The owned GraphQL TLS exchange failed'), {
    code: safeCodes.has(error?.code) ? error.code : 'ERR_GRAPHQL_WIRE',
  });
}
function handshake(socket, expectedAlpn) {
  assert.equal(socket.authorized, true);
  assert.equal(socket.getProtocol(), 'TLSv1.3');
  assert.equal(socket.alpnProtocol, expectedAlpn);
  assert.equal(socket.isSessionReused(), false);
  const cipher = socket.getCipher().standardName;
  assert.ok(typeof cipher === 'string' && cipher.length > 0 && cipher.length <= 128);
  return {
    authorized: true,
    protocol: socket.getProtocol(),
    alpn: socket.alpnProtocol,
    cipher,
    resumed: false,
  };
}

/** Stock Node engines own TLS/framing; resolve only after all physical owners close. */
export async function graphqlH2Request(
  origin,
  fixture,
  transport,
  {
    token = fixture.tokens[0],
    query = '{ ping }',
    wrongName = false,
    untrusted = false,
    signal,
  } = {},
) {
  assert.ok(['http2', 'http1-fallback'].includes(transport));
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert.equal(endpoint.origin, origin);
  assert.ok(signal === undefined || signal instanceof AbortSignal);
  if (signal?.aborted) throw safeFailure({ code: 'ABORT_ERR' });
  const encoded = Buffer.from(JSON.stringify({ query }));
  assert.ok(encoded.length <= 8192);
  const started = performance.now(),
    options = {
      host: endpoint.hostname,
      port: Number(endpoint.port),
      ca: untrusted ? [] : Buffer.from(fixture.ca, 'base64'),
      servername: wrongName ? 'wrong.invalid' : 'localhost',
      minVersion: 'TLSv1.3',
      rejectUnauthorized: true,
      ALPNProtocols: [transport === 'http2' ? 'h2' : 'http/1.1'],
    };
  return new Promise((resolve, reject) => {
    let socket, session, outgoing, tls, result, failure, secured;
    let socketClosed = false,
      sessionClosed = true,
      requestClosed = true;
    const settle = () => {
      if (!socketClosed || !sessionClosed || !requestClosed) return;
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      if (failure) reject(failure);
      else if (result)
        resolve({
          ...result,
          tls,
          elapsedMs: performance.now() - started,
          handshakeFromStartMs: secured - started,
          requestClosed: true,
          socketClosed: true,
          sessionClosed: transport === 'http2' ? true : null,
        });
      else reject(safeFailure());
    };
    const fail = (error) => {
      failure ??= safeFailure(error);
      if (transport === 'http2') {
        outgoing?.close(constants.NGHTTP2_CANCEL);
        session?.destroy();
      } else outgoing?.destroy();
      socket?.destroy();
      settle();
    };
    const abort = () => fail({ code: 'ABORT_ERR' });
    const timer = setTimeout(() => fail({ code: 'ETIMEDOUT' }), 10000);
    signal?.addEventListener('abort', abort, { once: true });
    const receive = (response, status, httpVersion) => {
      const chunks = [];
      let bytes = 0;
      response.on('data', (chunk) => {
        bytes += chunk.length;
        if (bytes > 4096) fail(new Error('The owned GraphQL response exceeded capacity'));
        else chunks.push(chunk);
      });
      response.once('error', fail);
      response.once('aborted', () => fail(new Error('The owned GraphQL response was aborted')));
      response.once('end', () => {
        try {
          result = {
            status,
            httpVersion,
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
          };
          if (transport === 'http2') session.close();
        } catch (error) {
          fail(error);
        }
      });
    };
    try {
      if (transport === 'http2') {
        socket = connectTls(options);
        socket.once('error', fail);
        socket.once('close', () => {
          socketClosed = true;
          settle();
        });
        socket.once('secureConnect', () => {
          try {
            tls = handshake(socket, 'h2');
            secured = performance.now();
            session = connectHttp2(origin, { createConnection: () => socket });
            sessionClosed = false;
            session.once('error', fail);
            session.once('close', () => {
              sessionClosed = true;
              socket.destroy();
              settle();
            });
            outgoing = session.request({
              ':method': 'POST',
              ':path': '/graphql',
              'content-type': 'application/json',
              authorization: 'Bearer ' + token,
            });
            requestClosed = false;
            outgoing.once('error', fail);
            outgoing.once('close', () => {
              requestClosed = true;
              settle();
            });
            outgoing.once('response', (headers) => receive(outgoing, headers[':status'], '2.0'));
            outgoing.end(encoded);
          } catch (error) {
            fail(error);
          }
        });
      } else {
        outgoing = httpsRequest(
          new URL('/graphql', origin),
          {
            ...options,
            method: 'POST',
            agent: false,
            headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
          },
          (response) => receive(response, response.statusCode, response.httpVersion),
        );
        requestClosed = false;
        outgoing.once('error', fail);
        outgoing.once('close', () => {
          requestClosed = true;
          settle();
        });
        outgoing.once('socket', (value) => {
          socket = value;
          socket.once('close', () => {
            socketClosed = true;
            settle();
          });
          socket.once('secureConnect', () => {
            try {
              tls = handshake(socket, 'http/1.1');
              secured = performance.now();
            } catch (error) {
              fail(error);
            }
          });
        });
        outgoing.end(encoded);
      }
    } catch (error) {
      if (!socket) socketClosed = true;
      fail(error);
    }
  });
}

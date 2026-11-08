// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import { request } from 'node:http';
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { createGraphqlSustainedCollector } from './graphql-sustained.mjs';
import { sharedPrivateValues } from './graphql-subscription-shared-policy.mjs';

const listen = (server) =>
  new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, server.sharedHost, () => {
      server.off('error', reject);
      resolve();
    });
  });
const retire = async (server) => {
  if (!server || !server.listening) return;
  server.closeAllConnections();
  await new Promise((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
};

/** Existing assigned address and trust files are required; this fixture never changes host networking. */
export async function startSharedSubscriptionFixture(configuration) {
  const pair = await generateKeyPair('RS256'),
    jwk = {
      ...(await exportJWK(pair.publicKey)),
      kid: 'shared-benchmark',
      alg: 'RS256',
      use: 'sig',
    },
    namespace = randomBytes(12).toString('hex'),
    audience = 'api://owned-shared-' + namespace;
  const tls = {
      key: await readFile(configuration.privateKeyFile),
      cert: await readFile(configuration.certificateFile),
      minVersion: 'TLSv1.3',
    },
    ca = (await readFile(configuration.caFile)).toString('base64');
  let issuer,
    collector,
    front,
    origin,
    failures = 0;
  const close = async () => {
    const errors = [];
    for (const operation of [() => retire(front), () => collector?.close(), () => retire(issuer)])
      try {
        await operation();
      } catch (error) {
        errors.push(error);
      }
    if (errors.length) throw new AggregateError(errors, 'Owned shared fixture cleanup failed');
  };
  try {
    issuer = createServer(tls, (incoming, response) => {
      response.setHeader('content-type', 'application/json');
      if (
        incoming.method !== 'GET' ||
        !['/keys', '/.well-known/openid-configuration'].includes(incoming.url)
      ) {
        response.writeHead(404);
        response.end('{}');
        return;
      }
      response.end(
        JSON.stringify(
          incoming.url === '/keys'
            ? { keys: [jwk] }
            : { issuer: origin, jwks_uri: origin + '/keys' },
        ),
      );
    });
    issuer.sharedHost = configuration.host;
    await listen(issuer);
    origin = 'https://' + configuration.host + ':' + issuer.address().port;
    const token = async (tenant, scope = 'orders:read') =>
      new SignJWT({ tenant_id: tenant, scope })
        .setProtectedHeader({ alg: 'RS256', kid: 'shared-benchmark', typ: 'JWT' })
        .setIssuer(origin)
        .setAudience(audience)
        .setSubject('shared-owned-subject')
        .setIssuedAt()
        .setExpirationTime('5m')
        .sign(pair.privateKey);
    const first = await token('owned-first'),
      second = await token('owned-second'),
      unscoped = await token('owned-first', 'orders:observe'),
      invalid = first.split('.');
    invalid[2] = (invalid[2][0] === 'A' ? 'B' : 'A') + invalid[2].slice(1);
    const fixture = {
      issuer: origin,
      audience,
      namespace,
      token: first,
      otherTenantToken: second,
      unscopedToken: unscoped,
      invalidToken: invalid.join('.'),
      tenants: ['owned-first', 'owned-second'],
      host: configuration.host,
      privateKeyFile: configuration.privateKeyFile,
      certificateFile: configuration.certificateFile,
      ca,
      brokerUrl: configuration.brokerUrl,
      closedBrokerUrl: configuration.closedBrokerUrl,
    };
    const privateValues = [...sharedPrivateValues(fixture), configuration.caFile];
    collector = await createGraphqlSustainedCollector(privateValues);
    // A TLS-only owned front preserves the existing collector's stock OTLP parsing/privacy rules.
    front = createServer({ ...tls, maxHeaderSize: 4096 }, (incoming, response) => {
      if (incoming.method !== 'POST' || !['/v1/traces', '/v1/metrics'].includes(incoming.url)) {
        response.writeHead(404);
        response.end('{}');
        return;
      }
      const outgoing = request(
        new URL(incoming.url, collector.endpoint),
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          signal: AbortSignal.timeout(5000),
        },
        (upstream) => {
          response.writeHead(upstream.statusCode, { 'content-type': 'application/json' });
          upstream.pipe(response);
        },
      );
      let bytes = 0;
      incoming.on('data', (chunk) => {
        bytes += chunk.length;
        if (bytes > 1048576) incoming.destroy();
      });
      incoming.on('error', () => outgoing.destroy());
      outgoing.on('error', () => {
        failures++;
        if (!response.headersSent) response.writeHead(502);
        response.end('{}');
      });
      incoming.pipe(outgoing);
    });
    front.sharedHost = configuration.host;
    front.requestTimeout = 5000;
    front.headersTimeout = 5000;
    await listen(front);
    return {
      fixture,
      privateValues,
      async fresh() {
        const tokenA = await token('owned-first'),
          tokenB = await token('owned-second'),
          unscopedToken = await token('owned-first', 'orders:observe'),
          parts = tokenA.split('.');
        parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
        const current = {
          ...fixture,
          token: tokenA,
          otherTenantToken: tokenB,
          unscopedToken,
          invalidToken: parts.join('.'),
        };
        privateValues.push(...[tokenA, tokenB, unscopedToken, current.invalidToken]);
        return current;
      },
      endpoint: 'https://' + configuration.host + ':' + front.address().port,
      begin: (directory) => collector.begin(directory),
      async end() {
        const result = await collector.end();
        assert.equal(failures, 0);
        return result;
      },
      close,
    };
  } catch (error) {
    let cleanupFailure;
    try {
      await close();
    } catch (cleanupError) {
      cleanupFailure = cleanupError;
    }
    if (cleanupFailure)
      throw new AggregateError(
        [error, cleanupFailure],
        'Owned shared fixture setup and cleanup failed',
        { cause: error },
      );
    throw error;
  }
}

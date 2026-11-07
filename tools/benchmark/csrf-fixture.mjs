// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { httpSecurityFixture } from '../../examples/postgres/dist-test/integration/http-security-fixture.js';
import { createHttpTlsFixture } from './http-tls.mjs';
import {
  countedCsrfSettings,
  csrfCookieName,
  csrfExchange,
  frameworkCsrf,
} from './csrf-workload.mjs';
import { rememberSensitiveValues, countSensitiveValues } from './mfa-privacy.mjs';

/** The controller owns actual authentication, external HMAC keys and independent PostgreSQL reads. */
export async function startCsrfFixture() {
  assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
  const fixture = await httpSecurityFixture(),
    fingerprints = new Set(),
    tasks = new Set();
  const remember = (value) => {
    if (typeof value === 'string') {
      if (value.length >= 16) {
        rememberSensitiveValues(value, fingerprints);
        for (const component of value.match(/[A-Za-z0-9_-]{32,2048}/g) ?? [])
          rememberSensitiveValues(component, fingerprints);
      }
    } else if (value && typeof value === 'object') {
      for (const field of Object.values(value)) remember(field);
    }
  };
  let tls,
    issuer,
    bridge,
    active,
    generation = 0,
    lastFailureCode = null;
  const counts = countedCsrfSettings(fixture.settings);
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      if (bridge?.listening) {
        bridge.closeAllConnections();
        await new Promise((done) => bridge.close(done));
      }
      await Promise.allSettled([...tasks]);
    } finally {
      try {
        await issuer?.close();
      } finally {
        try {
          await tls?.close();
        } finally {
          await fixture.close();
        }
      }
    }
  };
  try {
    tls = await createHttpTlsFixture();
    issuer = await frameworkCsrf(fixture.settings, tls);
    bridge = createServer({ maxHeaderSize: 4096 }, (request, response) => {
      const task = (async () => {
        assert.equal(request.method, 'POST');
        assert.equal(request.url, '/provider');
        assert.ok(active);
        const expected = Buffer.from('Bearer ' + active.bearer),
          supplied = Buffer.from(request.headers.authorization ?? '');
        assert.equal(supplied.length, expected.length);
        assert.ok(timingSafeEqual(supplied, expected));
        let bytes = 0;
        const chunks = [];
        for await (const chunk of request) {
          bytes += chunk.length;
          assert.ok(bytes <= 65536);
          chunks.push(chunk);
        }
        const { method, args } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.ok(Array.isArray(args) && args.length <= 4);
        remember(args);
        const abort = new AbortController(),
          interrupted = () => abort.abort();
        response.once('close', interrupted);
        const options = { signal: abort.signal, timeoutMs: 5000 };
        let result;
        try {
          if (method === 'resolve') {
            assert.equal(args.length, 1);
            result = await counts.settings.cookieSession.resolve(args[0], options);
          } else if (method === 'authority') {
            assert.equal(args[0], 'security-http.verify');
            assert.equal(args.length, 3);
            result = await counts.settings.authority.require(...args, options);
          } else if (method === 'digest') {
            assert.equal(args.length, 3);
            assert.equal(args[2], fixture.settings.csrfKeyRef);
            result = await counts.settings.csrfHmac.digest(...args, options);
          } else if (method === 'read') {
            assert.equal(args.length, 2);
            assert.equal(args[0], 'arkenivajs.security-http.csrf.v1');
            result = await counts.settings.csrfStore.store.read(...args, options);
          } else if (method === 'reset') {
            assert.equal(args.length, 0);
            counts.reset();
            result = true;
          } else if (method === 'revoke') {
            assert.equal(args.length, 0);
            assert.equal(active.revoked, false);
            await fixture.primary.revokePrimary(
              active.account.subject,
              String(active.account.identity.claims.sid),
            );
            active.revoked = true;
            result = true;
          } else throw new Error('Unsupported CSRF provider method');
        } finally {
          response.removeListener('close', interrupted);
        }
        remember(result);
        response
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ result }));
      })()
        .catch((error) => {
          lastFailureCode = [
            'EK_SESSION_INVALID',
            'EK_SESSION_EXPIRED',
            'EK_SESSION_REVOKED',
            'EK_SESSION_STORE',
            'EK_TIMEOUT',
            'EK_ABORTED',
            'ERR_ASSERTION',
          ].includes(error?.code)
            ? error.code
            : 'other';
          if (!response.headersSent) response.writeHead(403);
          response.end('{}');
        })
        .finally(() => tasks.delete(task));
      tasks.add(task);
    });
    bridge.requestTimeout = 6000;
    bridge.headersTimeout = 6000;
    await new Promise((done, reject) => {
      bridge.once('error', reject);
      bridge.listen(0, '127.0.0.1', done);
    });
    return {
      fingerprints,
      snapshot: () => ({ calls: counts.snapshot(), lastFailureCode }),
      postgresTlsEncrypted:
        (
          await fixture.backend.app.sql.query('main', {
            text: 'SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()',
          })
        ).rows[0].ssl === true,
      postgresVersion: String(
        (await fixture.backend.app.sql.query('main', { text: 'SHOW server_version' })).rows[0]
          .server_version,
      ),
      close,
      async profile() {
        const subject = String(++generation).padStart(3, '0'),
          policy = { absoluteTtlMs: 600000, idleTtlMs: 300000, cookieSameSite: 'lax' },
          account = await fixture.session(
            { sub: 'csrf-measure-' + subject, sid: 'csrf-measure-' + subject },
            policy,
            600,
          ),
          foreign = await fixture.session(
            {
              tenant_id: 'tenant-b',
              sub: 'csrf-foreign-' + subject,
              sid: 'csrf-foreign-' + subject,
            },
            policy,
            600,
          );
        const minimumExpiry = Date.now() + 270000;
        for (const grant of [account, foreign]) {
          assert.ok(grant.identity.claims.exp * 1000 >= minimumExpiry);
          const record = await fixture.primary.base.backend.store.read(
              'sessions.records.v1',
              grant.issued.sessionId,
            ),
            event = await fixture.primary.settings.store.store.read(
              'sessions.authority.v1',
              grant.issued.sessionId,
            );
          assert.equal(record.policy.absoluteTtlMs, 600000);
          assert.equal(record.policy.idleTtlMs, 300000);
          assert.ok(Date.parse(record.absoluteExpiresAt) >= minimumExpiry);
          assert.ok(Date.parse(record.expiresAt) >= minimumExpiry);
          assert.ok(Date.parse(event.expiresAt) >= minimumExpiry);
        }
        const issued = await csrfExchange(
          issuer,
          tls,
          {
            cookie: '__Host-session=' + account.issued.value,
            'x-session-hint': account.issued.sessionId,
          },
          '/token',
        );
        assert.equal(issued.status, 200);
        const token = JSON.parse(issued.body).token,
          cookies = issued.headers['set-cookie'];
        assert.match(token, /^v1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]+$/);
        assert.ok(Array.isArray(cookies) && cookies.length === 1);
        for (const attribute of ['Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'])
          assert.ok(cookies[0].includes(attribute));
        assert.ok(cookies[0].startsWith(csrfCookieName + '='));
        const cookie = cookies[0].split(';')[0];
        active = { account, bearer: randomBytes(32).toString('base64url'), revoked: false };
        const headers = {
          cookie: '__Host-session=' + account.issued.value + '; ' + cookie,
          origin: 'https://app.fixture.invalid',
          'x-csrf-token': token,
        };
        remember(account.issued);
        remember(account.token);
        remember(account.identity);
        remember(account.subject);
        remember(foreign.issued);
        remember(foreign.token);
        remember(foreign.identity);
        remember(foreign.subject);
        remember(token.split('.'));
        remember(headers);
        remember(active.bearer);
        for (const grant of [account, foreign])
          for (const component of grant.issued.value
            .split('.')
            .filter((value) => value.length >= 32))
            assert.ok(
              countSensitiveValues('Cookie: ss1.' + component + '.suffix', fingerprints) > 0,
            );
        const rows = await fixture.backend.app.sql.query('main', {
          text: `SELECT id,body FROM ${fixture.backend.schema}.security_records WHERE namespace=:namespace`,
          bindings: { namespace: 'arkenivajs.security-http.csrf.v1' },
        });
        assert.equal(rows.rows.length, generation);
        const encoded = JSON.stringify(rows.rows);
        for (const secret of [
          token,
          token.split('.')[1],
          account.issued.value,
          account.issued.sessionId,
          account.token,
        ])
          assert.equal(
            encoded.includes(secret),
            false,
            'Raw CSRF credentials reached durable state',
          );
        counts.reset();
        lastFailureCode = null;
        return {
          endpoint: 'http://127.0.0.1:' + bridge.address().port + '/provider',
          bearer: active.bearer,
          settings: {
            policy: fixture.settings.policy,
            allowedOrigins: fixture.settings.allowedOrigins,
            cookieRoutes: fixture.settings.cookieRoutes,
            csrfKeyRef: fixture.settings.csrfKeyRef,
          },
          tls: { certificateFile: tls.certificateFile, privateKeyFile: tls.privateKeyFile },
          headers,
          missingCookie: '__Host-session=' + account.issued.value,
          foreignCookie: '__Host-session=' + foreign.issued.value + '; ' + cookie,
        };
      },
      verify(successful) {
        assert.ok(active.revoked, 'The primary revocation control did not run');
        const full = successful + 2;
        assert.deepEqual(counts.snapshot(), {
          sessionResolve: full + 1,
          authorityRequire: full,
          nativeKeyDigest: full,
          ownerDigest: full,
          stateDigest: full,
          storeRead: full,
          storeCompareAndSet: 0,
        });
        return {
          calls: counts.snapshot(),
          committedCsrfRows: generation,
          rawCredentialsPersisted: false,
          actualPrimaryRevocation: true,
          sessionPolicy: { absoluteTtlMs: 600000, idleTtlMs: 300000 },
          signedBearerTtlSeconds: 600,
          fullProfileExpiryVerified: true,
          serverResourceScope: 'PostgreSQL server resources are not observed',
        };
      },
    };
  } catch (error) {
    await close();
    throw error;
  }
}

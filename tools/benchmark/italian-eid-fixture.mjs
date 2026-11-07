// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import { URLSearchParams } from 'node:url';
import { readFile } from 'node:fs/promises';
import {
  randomBytes,
  randomUUID,
  createHash,
  timingSafeEqual,
  generateKeyPairSync,
} from 'node:crypto';
import {
  generateKeyPair,
  exportJWK,
  exportPKCS8,
  exportSPKI,
  calculateJwkThumbprint,
  SignJWT,
  CompactEncrypt,
  jwtVerify,
} from 'jose';
import { calculatePKCECodeChallenge } from 'openid-client';
import { createHttpTlsFixture } from './http-tls.mjs';
import { italianEidDiagnostic } from './italian-eid-diagnostics.mjs';

const modes = ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'];
const maximumEntries = 16384;
const maximumBody = 65536;

/** A controlled issuer signs protocol data; it never implements a federation verifier. */
export async function createItalianEidFixture(system) {
  assert.ok(['spid', 'cie'].includes(system), 'Select the owned SPID or CIE OIDC fixture');
  const tls = await createHttpTlsFixture();
  let server;
  const tasks = new Set(),
    scopes = new Map(),
    codes = new Map(),
    secrets = new Map();
  const control = {
    rpActive: true,
    opActive: true,
    storage: true,
    authority: true,
    tamperIdToken: false,
  };
  const counts = {
    signedRequests: 0,
    tokenRequests: 0,
    acceptedTokens: 0,
    userInfoRequests: 0,
    metadataRequests: 0,
    statusRequests: 0,
    canonicalTokens: 0,
    providerFailures: 0,
  };
  const bearer = randomBytes(32).toString('base64url');
  const diagnostics = [];
  let origin, root, provider, relyingParty, profile;
  try {
    const [anchor, federation, signer, decryptor, protocol, canonical] = await Promise.all([
      generateKeyPair('ES256'),
      generateKeyPair('ES256'),
      generateKeyPair('RS256', { modulusLength: 2048, extractable: true }),
      generateKeyPairSync('rsa', { modulusLength: 2048 }),
      generateKeyPair('RS512', { modulusLength: 2048 }),
      generateKeyPair('ES256'),
    ]);
    const publicJwk = async (pair, kid, alg) => ({
      ...(await exportJWK(pair.publicKey)),
      kid,
      alg,
      use: 'sig',
    });
    const anchorJwk = await publicJwk(anchor, 'anchor', 'ES256');
    const federationJwk = await publicJwk(federation, 'provider-federation', 'ES256');
    const signerJwk = await exportJWK(signer.publicKey);
    Object.assign(signerJwk, {
      kid: await calculateJwkThumbprint(signerJwk),
      alg: 'RS256',
      use: 'sig',
    });
    const protocolJwk = await publicJwk(protocol, 'provider-protocol', 'RS512');
    const canonicalJwk = await publicJwk(canonical, 'canonical', 'ES256');
    const decryptKid = await calculateJwkThumbprint(await exportJWK(decryptor.publicKey));
    for (const [reference, bytes] of [
      ['state-encryption', randomBytes(32)],
      ['state-mac', randomBytes(32)],
      ['signing', Buffer.from(await exportPKCS8(signer.privateKey))],
      ['decryption', Buffer.from(await exportPKCS8(decryptor.privateKey))],
    ])
      secrets.set(reference, { bytes, keyVersion: randomUUID() });
    const statement = (issuer, subject, type, claims, key = anchor.privateKey, kid = 'anchor') => {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        iss: issuer,
        ...(subject ? { sub: subject } : {}),
        iat: now - 1,
        exp: now + 3600,
        ...claims,
      })
        .setProtectedHeader({ typ: type, alg: 'ES256', kid })
        .sign(key);
    };
    let rpMark, opMark;
    const configuration = () =>
      statement(
        provider,
        provider,
        'entity-statement+jwt',
        {
          jwks: { keys: [federationJwk] },
          authority_hints: [root],
          trust_marks: [{ id: origin + '/openid_provider/public/', trust_mark: opMark }],
          metadata: {
            openid_provider: {
              issuer: provider,
              authorization_endpoint: provider + '/authorize',
              token_endpoint: provider + '/token',
              userinfo_endpoint: provider + '/userinfo',
              jwks: { keys: [protocolJwk] },
              scopes_supported: ['openid'],
              response_types_supported: ['code'],
              code_challenge_methods_supported: ['S256'],
              request_object_signing_alg_values_supported: ['RS256'],
              acr_values_supported: ['https://www.spid.gov.it/SpidL2'],
              client_registration_types_supported: ['automatic'],
              request_parameter_supported: true,
              claims_parameter_supported: true,
              token_endpoint_auth_methods_supported: ['private_key_jwt'],
              token_endpoint_auth_signing_alg_values_supported: ['RS256'],
              id_token_signing_alg_values_supported: ['RS512'],
              userinfo_signing_alg_values_supported: ['RS512'],
              ...(system === 'cie'
                ? {
                    id_token_encryption_alg_values_supported: ['RSA-OAEP'],
                    id_token_encryption_enc_values_supported: ['A128CBC-HS256'],
                  }
                : {}),
              userinfo_encryption_alg_values_supported: ['RSA-OAEP-256'],
              userinfo_encryption_enc_values_supported: ['A256CBC-HS512'],
            },
          },
        },
        federation.privateKey,
        'provider-federation',
      );
    const encrypt = (value, id = false) =>
      new CompactEncrypt(Buffer.from(value))
        .setProtectedHeader({
          alg: id ? 'RSA-OAEP' : 'RSA-OAEP-256',
          enc: id ? 'A128CBC-HS256' : 'A256CBC-HS512',
          kid: decryptKid,
          cty: 'JWT',
        })
        .encrypt(decryptor.publicKey);
    const scopeFor = (mode) => {
      assert.ok(modes.includes(mode));
      if (!scopes.has(mode))
        scopes.set(mode, {
          rows: new Map(),
          claims: new Map(),
          counts: {
            reads: 0,
            creates: 0,
            claims: 0,
            deniedClaims: 0,
            secretReads: 0,
            authorizations: 0,
            mappings: 0,
          },
        });
      return scopes.get(mode);
    };
    const privateCall = async (input) => {
      assert.ok(input && typeof input === 'object' && !Array.isArray(input));
      const scope = scopeFor(input.mode),
        args = input.args ?? [];
      if (input.method === 'recordFailure') {
        assert.ok(diagnostics.length < 32);
        const value = args[0];
        diagnostics.push({
          mode: input.mode,
          ...italianEidDiagnostic(value.stage, { code: value.errorCode }, value.counters),
        });
        return true;
      }
      if (input.method === 'issue') {
        const url = new URL(args[0]);
        assert.equal(url.origin + url.pathname, provider + '/authorize');
        const encoded = url.searchParams.get('request');
        const { payload } = await jwtVerify(encoded, signer.publicKey, {
          algorithms: ['RS256'],
          issuer: relyingParty,
          audience: provider,
        });
        assert.equal(payload.redirect_uri, profile.redirectUri);
        assert.equal(payload.response_type, 'code');
        assert.equal(payload.scope, 'openid');
        assert.equal(payload.code_challenge_method, 'S256');
        assert.equal(payload.acr_values, 'https://www.spid.gov.it/SpidL2');
        assert.match(payload.state, /^[a-f0-9]{64}$/);
        assert.match(payload.nonce, /^[a-f0-9]{64}$/);
        assert.match(payload.code_challenge, /^[A-Za-z0-9_-]{43}$/);
        assert.ok(
          codes.size < maximumEntries,
          'The owned authorization-code capacity is exhausted',
        );
        const code = randomUUID();
        codes.set(code, {
          mode: input.mode,
          nonce: payload.nonce,
          challenge: payload.code_challenge,
        });
        counts.signedRequests++;
        const callback = new URL(profile.redirectUri);
        callback.searchParams.set('code', code);
        callback.searchParams.set('state', payload.state);
        callback.searchParams.set('iss', provider);
        return { callback: callback.href };
      }
      if (input.method === 'secret') {
        const value = secrets.get(args[0]);
        assert.ok(value);
        scope.counts.secretReads++;
        return { encoded: value.bytes.toString('base64url'), keyVersion: value.keyVersion };
      }
      if (['authorizeBegin', 'authorizeConsume'].includes(input.method)) {
        scope.counts.authorizations++;
        assert.equal(control.authority, true, 'The fixture ceremony authority is unavailable');
        return true;
      }
      if (input.method === 'canonical') {
        assert.equal(args[0].issuer, provider);
        assert.equal(args[0].subject, 'owned-upstream-subject');
        assert.equal(args[0].system, system);
        assert.equal(args[0].assurance, system + '-l2');
        scope.counts.mappings++;
        counts.canonicalTokens++;
        return {
          bearer: await new SignJWT({ tenant_id: 'owned-tenant', scope: 'application:read' })
            .setProtectedHeader({ alg: 'ES256', kid: 'canonical', typ: 'JWT' })
            .setIssuer(origin + '/accounts')
            .setSubject('owned-canonical-subject')
            .setAudience('api://owned-eid')
            .setIssuedAt()
            .setExpirationTime('2m')
            .sign(canonical.privateKey),
        };
      }
      if (input.method === 'counts') return { ...counts, ...scope.counts };
      if (input.method === 'providerConfiguration') return configuration();
      assert.equal(control.storage, true, 'The fixture state provider is unavailable');
      const [namespace, id] = args;
      assert.ok(
        [
          `arkenivajs.${system}.authorization.v1`,
          `arkenivajs.${system}.authorization.v1.spent`,
        ].includes(namespace),
      );
      assert.match(id, /^[a-f0-9]{64}$/);
      const key = JSON.stringify([namespace, id]);
      if (input.method === 'read') {
        scope.counts.reads++;
        const row = scope.rows.get(key);
        if (row && Date.parse(row.expiresAt) <= Date.now()) {
          scope.rows.delete(key);
          return null;
        }
        return row ?? null;
      }
      if (input.method === 'compareAndSet') {
        const previous = scope.rows.get(key);
        if ((previous?.version ?? null) !== args[2]) return { committed: false };
        assert.ok(scope.rows.size < maximumEntries, 'The owned state capacity is exhausted');
        const version = randomUUID();
        if (args[3] === null) scope.rows.delete(key);
        else scope.rows.set(key, { ...args[3], version });
        scope.counts.creates++;
        return { committed: true, version };
      }
      if (input.method === 'claimOnce') {
        if ((scope.claims.get(key) ?? 0) > Date.now()) {
          scope.counts.deniedClaims++;
          return false;
        }
        assert.ok(scope.claims.size < maximumEntries, 'The owned claim capacity is exhausted');
        const expiry = Date.parse(args[2]);
        assert.ok(expiry > Date.now());
        scope.claims.set(key, expiry);
        scope.counts.claims++;
        return true;
      }
      throw new Error('The eID fixture operation is not supported');
    };
    server = createServer(
      {
        key: await readFile(tls.privateKeyFile),
        cert: await readFile(tls.certificateFile),
        minVersion: 'TLSv1.3',
      },
      (request, response) => {
        const task = (async () => {
          const chunks = [];
          let size = 0;
          for await (const chunk of request) {
            size += chunk.length;
            assert.ok(size <= maximumBody);
            chunks.push(chunk);
          }
          const body = Buffer.concat(chunks).toString('utf8'),
            target = new URL(request.url, origin);
          const send = (value, type = 'application/json') =>
            response
              .writeHead(200, { 'content-type': type })
              .end(typeof value === 'string' ? value : JSON.stringify(value));
          if (target.pathname === '/_fixture') {
            assert.equal(request.method, 'POST');
            const actual = Buffer.from(request.headers['x-owned-eid'] ?? ''),
              expected = Buffer.from(bearer);
            assert.equal(actual.length, expected.length);
            assert.ok(timingSafeEqual(actual, expected));
            return send(JSON.stringify(await privateCall(JSON.parse(body))));
          }
          if (target.pathname === '/canonical-jwks')
            return send({ keys: [canonicalJwk] }, 'application/jwk-set+json');
          if (target.pathname.startsWith('/root/')) {
            assert.equal(request.headers.authorization, undefined);
            assert.equal(request.headers.cookie, undefined);
            counts.metadataRequests++;
            if (target.pathname === '/root/.well-known/openid-federation')
              return send(
                await statement(root, root, 'entity-statement+jwt', {
                  jwks: { keys: [anchorJwk] },
                  constraints: { max_path_length: 0 },
                  trust_mark_issuers: {
                    [origin + '/openid_relying_party/public/']: [root],
                    [origin + '/openid_provider/public/']: [root],
                  },
                  metadata: {
                    federation_entity: {
                      federation_fetch_endpoint: root + '/fetch',
                      federation_trust_mark_status_endpoint: root + '/status',
                    },
                  },
                }),
                'application/entity-statement+jwt',
              );
            if (target.pathname === '/root/fetch') {
              const subject = target.searchParams.get('sub');
              assert.ok([relyingParty, provider].includes(subject));
              return send(
                await statement(root, subject, 'entity-statement+jwt', {
                  jwks: { keys: [subject === relyingParty ? signerJwk : federationJwk] },
                }),
                'application/entity-statement+jwt',
              );
            }
            if (target.pathname === '/root/status') {
              const mark = new URLSearchParams(body).get('trust_mark');
              assert.ok([rpMark, opMark].includes(mark));
              counts.statusRequests++;
              return send(
                await statement(root, undefined, 'trust-mark-status-response+jwt', {
                  trust_mark: mark,
                  status: (mark === rpMark ? control.rpActive : control.opActive)
                    ? 'active'
                    : 'revoked',
                }),
                'application/trust-mark-status-response+jwt',
              );
            }
          }
          if (target.pathname === '/provider/.well-known/openid-federation') {
            counts.metadataRequests++;
            return send(await configuration(), 'application/entity-statement+jwt');
          }
          if (target.pathname === '/provider/token') {
            counts.tokenRequests++;
            assert.equal(request.method, 'POST');
            const form = new URLSearchParams(body),
              code = form.get('code'),
              record = codes.get(code);
            assert.ok(record, 'The fixture code has already been consumed or is unknown');
            codes.delete(code);
            assert.equal(form.get('redirect_uri'), profile.redirectUri);
            assert.equal(form.get('client_id'), relyingParty);
            assert.equal(form.get('grant_type'), 'authorization_code');
            await jwtVerify(form.get('client_assertion'), signer.publicKey, {
              algorithms: ['RS256'],
              issuer: relyingParty,
              subject: relyingParty,
              audience: provider + '/token',
            });
            assert.equal(
              await calculatePKCECodeChallenge(form.get('code_verifier')),
              record.challenge,
            );
            const now = Math.floor(Date.now() / 1000);
            const access = await new SignJWT({
              client_id: relyingParty,
              scope: 'openid',
              jti: randomUUID(),
            })
              .setProtectedHeader({ alg: 'RS512', kid: 'provider-protocol', typ: 'at+jwt' })
              .setIssuer(provider)
              .setSubject('owned-upstream-subject')
              .setAudience(provider + '/userinfo')
              .setIssuedAt(now)
              .setExpirationTime(now + 120)
              .sign(protocol.privateKey);
            let id = await new SignJWT({
              nonce: record.nonce,
              acr: 'https://www.spid.gov.it/SpidL2',
              nbf: now,
              jti: randomUUID(),
              at_hash: createHash('sha512')
                .update(access, 'ascii')
                .digest()
                .subarray(0, 32)
                .toString('base64url'),
            })
              .setProtectedHeader({ alg: 'RS512', kid: 'provider-protocol', cty: 'JWT' })
              .setIssuer(provider)
              .setSubject('owned-upstream-subject')
              .setAudience(relyingParty)
              .setIssuedAt(now)
              .setExpirationTime(now + 120)
              .sign(protocol.privateKey);
            if (control.tamperIdToken) {
              const parts = id.split('.');
              parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
              id = parts.join('.');
            }
            counts.acceptedTokens++;
            return send({
              access_token: access,
              id_token: system === 'cie' ? await encrypt(id, true) : id,
              token_type: 'Bearer',
              expires_in: 120,
            });
          }
          if (target.pathname === '/provider/userinfo') {
            counts.userInfoRequests++;
            assert.equal(request.method, 'GET');
            assert.match(request.headers.authorization ?? '', /^Bearer /);
            await jwtVerify(request.headers.authorization.slice(7), protocol.publicKey, {
              algorithms: ['RS512'],
              issuer: provider,
              audience: provider + '/userinfo',
            });
            const signed = await new SignJWT({ name: 'Owned Synthetic Account' })
              .setProtectedHeader({ alg: 'RS512', kid: 'provider-protocol' })
              .setIssuer(provider)
              .setSubject('owned-upstream-subject')
              .setAudience(relyingParty)
              .setIssuedAt()
              .setExpirationTime('2m')
              .sign(protocol.privateKey);
            return send(await encrypt(signed), 'application/jwt');
          }
          throw new Error('The owned issuer destination is not permitted');
        })()
          .catch(() => {
            counts.providerFailures++;
            if (!response.headersSent)
              response.writeHead(400, { 'content-type': 'application/json' });
            response.end('{"error":"owned_fixture_rejected"}');
          })
          .finally(() => tasks.delete(task));
        tasks.add(task);
      },
    );
    await new Promise((done, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', done);
    });
    origin = 'https://127.0.0.1:' + server.address().port;
    root = origin + '/root';
    provider = origin + '/provider';
    relyingParty = origin + '/rp';
    rpMark = await statement(root, relyingParty, 'trust-mark+jwt', {
      id: origin + '/openid_relying_party/public/',
    });
    opMark = await statement(root, provider, 'trust-mark+jwt', {
      id: origin + '/openid_provider/public/',
    });
    profile = {
      schemaVersion: '1.0.0',
      profileId: 'owned-profile',
      system,
      protocol: 'oidc-federation',
      entityId: relyingParty,
      clientId: relyingParty,
      redirectUri: relyingParty + '/callback',
      signingKeyRef: 'signing',
      expectedIssuers: [provider],
      allowedAssurance: [system + '-l2'],
      metadata: {
        trustAnchors: [
          {
            issuer: root,
            kid: 'anchor',
            publicKeyPem: await exportSPKI(anchor.publicKey),
            validFrom: new Date(Date.now() - 60000).toISOString(),
            expiresAt: new Date(Date.now() + 3600000).toISOString(),
          },
        ],
        approvedMetadataEndpoints: [
          root + '/.well-known/openid-federation',
          root + '/fetch',
          root + '/status',
          provider + '/.well-known/openid-federation',
        ],
        maxBytes: maximumBody,
        maxChainDepth: 4,
        refreshIntervalSeconds: 60,
        revocation: 'mandatory',
        stalePolicy: 'reject',
      },
      subjectClaim: 'sub',
      tenantMappingId: 'owned-accounts',
      identityMappingVersion: '1',
      sessionTtlSeconds: 300,
      oidcRegistration: {
        authorityHints: [root],
        trustMarks: [rpMark],
        organization: {
          organizationName: 'Owned Synthetic Fixture',
          homepageUri: origin,
          policyUri: origin + '/policy',
          contacts: ['office@example.test'],
          resolveEndpoint: origin + '/resolve',
        },
        signingAlgorithm: 'RS256',
        idTokenSigningAlgorithm: 'RS512',
        userInfoSigningAlgorithm: 'RS512',
        decryptionKeyRef: 'decryption',
        ...(system === 'cie'
          ? { idTokenEncryption: { algorithm: 'RSA-OAEP', encryption: 'A128CBC-HS256' } }
          : {}),
        userInfoEncryption: { algorithm: 'RSA-OAEP-256', encryption: 'A256CBC-HS512' },
        requestedClaims: ['name'],
        approvedProtocolEndpoints: [provider + '/token', provider + '/userinfo'],
      },
    };
    let closed = false;
    return {
      fixture: Object.freeze({
        system,
        origin,
        provider,
        relyingParty,
        profile,
        endpoint: origin + '/_fixture',
        bearer,
        caFile: tls.certificateFile,
        protocolJwks: { keys: [protocolJwk] },
        decryptionKid: decryptKid,
      }),
      control,
      diagnostics: () => [...diagnostics],
      observations: () => ({ ...counts, pendingCodes: codes.size, activeRequests: tasks.size }),
      privacyValues: [
        origin,
        bearer,
        'owned-upstream-subject',
        'owned-canonical-subject',
        'owned-tenant',
        'Owned Synthetic Account',
        '/owned-return',
      ],
      async close() {
        if (closed) return;
        closed = true;
        try {
          server.closeAllConnections();
          await new Promise((done) => server.close(done));
          await Promise.allSettled([...tasks]);
        } finally {
          codes.clear();
          scopes.clear();
          for (const value of secrets.values()) value.bytes.fill(0);
          secrets.clear();
          await tls.close();
        }
      },
    };
  } catch (error) {
    if (server?.listening) {
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
    }
    for (const value of secrets.values()) value.bytes.fill(0);
    await tls.close();
    throw error;
  }
}

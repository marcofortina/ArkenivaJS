// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:https';
import {
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  createVerify,
  timingSafeEqual,
  X509Certificate,
} from 'node:crypto';
import { readFile, writeFile, chmod } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { dirname, join } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { DOMParser } from '@xmldom/xmldom';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import {
  signed,
  root,
  foreign,
  protocol,
} from '../../packages/identity-spid/dist-test/fixtures/saml-metadata.js';
import { samlResponse } from '../../packages/identity-spid/dist-test/fixtures/saml-response.js';
import { createHttpTlsFixture } from './http-tls.mjs';
import { italianEidDiagnostic } from './italian-eid-diagnostics.mjs';

/** Only trusted issuer generators are reused; verification remains in the selected SDKs/public capabilities. */
export async function createItalianSpidSamlFixture() {
  const tls = await createHttpTlsFixture(),
    scopes = new Map(),
    seen = new Set(),
    tasks = new Set(),
    material = new Map();
  const control = {
    rpActive: true,
    idpActive: true,
    storage: true,
    authority: true,
    tamper: false,
    wrongAudience: false,
    wrongAssurance: false,
  };
  const counts = {
    signedRedirects: 0,
    issuedResponses: 0,
    metadataRequests: 0,
    statusRequests: 0,
    canonicalTokens: 0,
    providerFailures: 0,
  };
  let server, origin, provider, relyingParty, profile, idpXml;
  const bearer = randomBytes(32).toString('base64url');
  const diagnostics = [];
  try {
    const rp = generateKeyPairSync('rsa', { modulusLength: 2048 }),
      canonical = await generateKeyPair('ES256');
    const certificate = async (name, key) => {
      const keyPath = join(dirname(tls.privateKeyFile), name + '.key'),
        path = join(dirname(tls.privateKeyFile), name + '.pem');
      await writeFile(keyPath, key.export({ format: 'pem', type: 'pkcs8' }), {
        mode: 0o600,
        flag: 'wx',
      });
      await promisify(execFile)(
        'openssl',
        [
          'req',
          '-x509',
          '-key',
          keyPath,
          '-out',
          path,
          '-days',
          '1',
          '-subj',
          '/CN=Owned SPID SAML Fixture',
        ],
        { timeout: 10000, maxBuffer: 65536 },
      );
      await chmod(path, 0o600);
      const pem = await readFile(path, 'utf8');
      return { pem, encoded: new X509Certificate(pem).raw.toString('base64') };
    };
    const rpCertificate = await certificate('rp', rp.privateKey),
      idpCertificate = await certificate('idp', foreign.privateKey),
      canonicalJwk = {
        ...(await exportJWK(canonical.publicKey)),
        alg: 'ES256',
        kid: 'canonical',
        use: 'sig',
      };
    for (const [ref, bytes] of [
      ['state-encryption', randomBytes(32)],
      ['state-mac', randomBytes(32)],
      ['signing', Buffer.from(rp.privateKey.export({ format: 'pem', type: 'pkcs8' }))],
      ['certificate', Buffer.from(rpCertificate.pem)],
    ])
      material.set(ref, { bytes, keyVersion: randomUUID() });
    const scopeFor = (mode) => {
      assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
      if (!scopes.has(mode))
        scopes.set(mode, {
          rows: new Map(),
          claims: new Map(),
          samlPrefix: undefined,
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
    const rpc = async (input) => {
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
      if (input.method === 'counts') return { ...counts, ...scope.counts };
      if (input.method === 'providerConfiguration') return idpXml;
      if (input.method === 'secret') {
        const value = material.get(args[0]);
        assert.ok(value);
        scope.counts.secretReads++;
        return { encoded: value.bytes.toString('base64url'), keyVersion: value.keyVersion };
      }
      if (['authorizeBegin', 'authorizeConsume'].includes(input.method)) {
        scope.counts.authorizations++;
        assert.equal(control.authority, true);
        return true;
      }
      if (input.method === 'canonical') {
        assert.equal(input.args[0].issuer, provider);
        assert.equal(input.args[0].subject, 'owned-upstream-subject');
        assert.equal(input.args[0].system, 'spid');
        assert.equal(input.args[0].assurance, 'spid-l2');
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
      if (input.method === 'issue') {
        const login = args[0],
          target = new URL(login.redirectUrl);
        assert.equal(target.origin + target.pathname, provider + '/login');
        assert.deepEqual(
          [...target.searchParams.keys()].sort(),
          ['RelayState', 'SAMLRequest', 'SigAlg', 'Signature'].sort(),
        );
        assert.equal(
          target.searchParams.get('SigAlg'),
          'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
        );
        const raw = target.search.slice(1).split('&');
        const signedQuery = ['SAMLRequest', 'RelayState', 'SigAlg']
          .map((name) => {
            const matches = raw.filter((part) => part.startsWith(name + '='));
            assert.equal(matches.length, 1);
            return matches[0];
          })
          .join('&');
        assert.equal(
          createVerify('RSA-SHA256')
            .update(signedQuery)
            .verify(rp.publicKey, Buffer.from(target.searchParams.get('Signature'), 'base64')),
          true,
        );
        const xml = inflateRawSync(Buffer.from(target.searchParams.get('SAMLRequest'), 'base64'), {
          maxOutputLength: 65536,
        }).toString('utf8');
        assert.doesNotMatch(xml, /<!DOCTYPE|<!ENTITY/i);
        const document = new DOMParser({
            errorHandler: {
              warning() {
                throw new Error('Invalid owned SAML request');
              },
              error() {
                throw new Error('Invalid owned SAML request');
              },
              fatalError() {
                throw new Error('Invalid owned SAML request');
              },
            },
          }).parseFromString(xml, 'application/xml'),
          request = document.documentElement;
        assert.equal(request.localName, 'AuthnRequest');
        assert.equal(request.namespaceURI, protocol);
        const id = request.getAttribute('ID');
        assert.match(id, /^_[a-f0-9]{40}$/);
        assert.equal(target.searchParams.get('RelayState'), id);
        assert.equal(request.getAttribute('Destination'), provider + '/login');
        assert.equal(request.getAttribute('AssertionConsumerServiceURL'), profile.redirectUri);
        assert.equal(
          request.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer')[0]
            ?.textContent,
          relyingParty,
        );
        assert.equal(
          request.getElementsByTagNameNS(
            'urn:oasis:names:tc:SAML:2.0:assertion',
            'AuthnContextClassRef',
          )[0]?.textContent,
          'https://www.spid.gov.it/SpidL2',
        );
        assert.match(login.transactionId, /^[a-f0-9]{64}$/);
        assert.equal(seen.has(id), false);
        assert.ok(seen.size < 65536);
        seen.add(id);
        counts.signedRedirects++;
        const callback = samlResponse(
          { input: { issuer: provider }, document: { profile } },
          login,
          {
            subject: 'owned-upstream-subject',
            attributes: { name: ['Owned Synthetic Account'] },
            ...(control.wrongAudience ? { audience: origin + '/foreign' } : {}),
            ...(control.wrongAssurance ? { context: 'https://www.spid.gov.it/SpidL1' } : {}),
          },
        );
        if (control.tamper)
          callback.samlResponse = Buffer.from(
            Buffer.from(callback.samlResponse, 'base64')
              .toString('utf8')
              .replace('Owned Synthetic Account', 'Altered Synthetic Account'),
          ).toString('base64');
        counts.issuedResponses++;
        return { callback };
      }
      assert.equal(control.storage, true);
      const [namespace, id] = args;
      const saml = /^saml:([a-f0-9]{64}):(requests|sessions|used|capacity)$/.exec(namespace);
      if (saml) {
        scope.samlPrefix ??= saml[1];
        assert.equal(saml[1], scope.samlPrefix);
        assert.match(id, /^(?:r_[a-f0-9]{40}|[a-f0-9]{64})$/);
      } else {
        assert.ok(
          ['arkenivajs.spid.authorization.v1', 'arkenivajs.spid.authorization.v1.spent'].includes(
            namespace,
          ),
        );
        assert.match(id, /^[a-f0-9]{64}$/);
      }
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
        const before = scope.rows.get(key);
        if ((before?.version ?? null) !== args[2]) return { committed: false };
        assert.ok(scope.rows.size < 65536);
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
        assert.ok(scope.claims.size < 65536);
        const expiry = Date.parse(args[2]);
        assert.ok(expiry > Date.now());
        scope.claims.set(key, expiry);
        scope.counts.claims++;
        return true;
      }
      throw new Error('The owned SPID SAML operation is not supported');
    };
    server = createServer(
      {
        key: await readFile(tls.privateKeyFile),
        cert: await readFile(tls.certificateFile),
        minVersion: 'TLSv1.3',
      },
      (request, response) => {
        const task = (async () => {
          let bytes = 0;
          const chunks = [];
          for await (const chunk of request) {
            bytes += chunk.length;
            assert.ok(bytes <= 65536);
            chunks.push(chunk);
          }
          const target = new URL(request.url, origin),
            send = (value, type = 'application/json') =>
              response
                .writeHead(200, { 'content-type': type })
                .end(typeof value === 'string' ? value : JSON.stringify(value));
          if (target.pathname === '/_fixture') {
            assert.equal(request.method, 'POST');
            const actual = Buffer.from(request.headers['x-owned-eid'] ?? ''),
              expected = Buffer.from(bearer);
            assert.equal(actual.length, expected.length);
            assert.equal(timingSafeEqual(actual, expected), true);
            return send(
              JSON.stringify(await rpc(JSON.parse(Buffer.concat(chunks).toString('utf8')))),
            );
          }
          assert.equal(request.method, 'GET');
          assert.equal(request.headers.authorization, undefined);
          assert.equal(request.headers.cookie, undefined);
          if (target.pathname === '/canonical-jwks')
            return send({ keys: [canonicalJwk] }, 'application/jwk-set+json');
          const role =
            target.pathname === '/registry/sp' || target.pathname === '/registry/sp-status'
              ? 'sp'
              : target.pathname === '/registry/idp' || target.pathname === '/registry/idp-status'
                ? 'idp'
                : undefined;
          assert.ok(role);
          if (target.pathname.endsWith('-status')) {
            counts.statusRequests++;
            return send({
              entity_id: role === 'sp' ? relyingParty : provider,
              _deleted: 'N',
              _disabled: (role === 'sp' ? control.rpActive : control.idpActive) ? 'N' : 'Y',
              delete_date: null,
              signing_certificate_x509: [
                role === 'sp' ? rpCertificate.encoded : idpCertificate.encoded,
              ],
            });
          }
          counts.metadataRequests++;
          return send(role === 'sp' ? metadata('sp') : idpXml, 'application/samlmetadata+xml');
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
    provider = origin + '/idp';
    relyingParty = origin + '/rp';
    const registrySources = Object.fromEntries(
      [
        [relyingParty, 'sp'],
        [provider, 'idp'],
      ].map(([entity, role]) => [
        entity,
        {
          metadataEndpoint: origin + '/registry/' + role,
          statusEndpoint: origin + '/registry/' + role + '-status',
        },
      ]),
    );
    profile = {
      schemaVersion: '1.0.0',
      profileId: 'owned-profile',
      system: 'spid',
      protocol: 'saml2',
      entityId: relyingParty,
      redirectUri: relyingParty + '/acs',
      signingKeyRef: 'signing',
      expectedIssuers: [provider],
      allowedAssurance: ['spid-l2'],
      metadata: {
        trustAnchors: [
          {
            issuer: origin + '/registry',
            kid: 'owned-registry',
            publicKeyPem: root.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
            validFrom: new Date(Date.now() - 60000).toISOString(),
            expiresAt: new Date(Date.now() + 3600000).toISOString(),
          },
        ],
        approvedMetadataEndpoints: Object.values(registrySources).flatMap((source) => [
          source.metadataEndpoint,
          source.statusEndpoint,
        ]),
        maxBytes: 65536,
        refreshIntervalSeconds: 60,
        maxChainDepth: 4,
        revocation: 'mandatory',
        stalePolicy: 'reject',
      },
      subjectClaim: 'NameID',
      tenantMappingId: 'owned-accounts',
      identityMappingVersion: '1',
      sessionTtlSeconds: 300,
      samlRegistration: { signingCertificateRef: 'certificate', registrySources },
    };
    const validUntil = new Date(Date.now() + 3600000).toISOString();
    function metadata(role) {
      const cert = role === 'sp' ? rpCertificate.encoded : idpCertificate.encoded;
      return signed({
        role,
        entity: role === 'sp' ? relyingParty : provider,
        expiry: validUntil,
        descriptorAttributes:
          role === 'sp' ? ' AuthnRequestsSigned="true"' : ' WantAuthnRequestsSigned="true"',
        descriptorContent:
          `<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>${cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
          (role === 'sp'
            ? `<md:AssertionConsumerService index="0" isDefault="true" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${profile.redirectUri}"/>`
            : `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${provider}/login"/>`),
      });
    }
    idpXml = metadata('idp');
    let closed = false;
    return {
      fixture: {
        system: 'spid',
        protocol: 'saml2',
        origin,
        endpoint: origin + '/_fixture',
        relyingParty,
        provider,
        profile,
        bearer,
        caFile: tls.certificateFile,
        idpCertificate: idpCertificate.pem,
      },
      control,
      diagnostics: () => [...diagnostics],
      observations: () => ({ ...counts, activeRequests: tasks.size }),
      privacyValues: [
        origin,
        bearer,
        'owned-upstream-subject',
        'owned-canonical-subject',
        'owned-tenant',
        'Owned Synthetic Account',
      ],
      async close() {
        if (closed) return;
        closed = true;
        try {
          server.closeAllConnections();
          await new Promise((done) => server.close(done));
          await Promise.allSettled([...tasks]);
        } finally {
          scopes.clear();
          seen.clear();
          for (const value of material.values()) value.bytes.fill(0);
          material.clear();
          await tls.close();
        }
      },
    };
  } catch (error) {
    if (server?.listening) {
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
    }
    for (const value of material.values()) value.bytes.fill(0);
    await tls.close();
    throw error;
  }
}

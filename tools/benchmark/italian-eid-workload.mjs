// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { request } from 'node:https';
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import {
  Configuration,
  PrivateKeyJwt,
  buildAuthorizationUrlWithJAR,
  authorizationCodeGrant,
  fetchUserInfo,
  calculatePKCECodeChallenge,
  randomPKCECodeVerifier,
  enableDecryptingResponses,
  enableNonRepudiationChecks,
  setJwksCache,
  modifyAssertion,
} from 'openid-client';
import { importPKCS8 } from 'jose';
import { italianEidDiagnostic } from './italian-eid-diagnostics.mjs';

export const italianEidIterations = 100;
export const italianEidWarmupIterations = 20;
const owned = new WeakMap();

/** The private RPC uses explicit CA verification; public protocol transports retain their own TLS policy. */
export async function italianEidPorts(fixture, mode) {
  assert.ok(['spid', 'cie'].includes(fixture.system));
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  const endpoint = new URL(fixture.endpoint);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert.equal(endpoint.pathname, '/_fixture');
  assert.equal(endpoint.origin, fixture.origin);
  const ca = await readFile(fixture.caFile),
    material = new Map();
  let closed = false;
  const call = (method, args = []) =>
    new Promise((resolve, reject) => {
      assert.equal(closed, false, 'The owned eID provider is closed');
      const encoded = Buffer.from(JSON.stringify({ mode, method, args }));
      assert.ok(encoded.length <= 65536, 'The private eID request exceeds its bound');
      const child = request(
        endpoint,
        {
          method: 'POST',
          ca,
          minVersion: 'TLSv1.3',
          headers: {
            'content-type': 'application/json',
            'content-length': encoded.length,
            'x-owned-eid': fixture.bearer,
          },
          signal: AbortSignal.timeout(10000),
        },
        (response) => {
          const chunks = [];
          let size = 0;
          response.on('data', (chunk) => {
            size += chunk.length;
            if (size > 65536)
              child.destroy(new Error('The private eID response exceeds its bound'));
            else chunks.push(chunk);
          });
          response.once('error', () => reject(new Error('The private eID response failed')));
          response.once('end', () => {
            if (response.statusCode !== 200)
              return reject(new Error('The owned eID provider rejected the operation'));
            try {
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch {
              reject(new Error('The owned eID provider returned an invalid response'));
            }
          });
        },
      );
      child.once('error', () => reject(new Error('The verified eID provider transport failed')));
      child.end(encoded);
    });
  const secrets = {
    usage: 'test-only',
    async get(reference) {
      const result = await call('secret', [reference]);
      const next = Buffer.from(result.encoded, 'base64url');
      const previous = material.get(reference);
      if (previous && previous.keyVersion === result.keyVersion && previous.bytes.equals(next)) {
        next.fill(0);
        return previous;
      }
      previous?.bytes.fill(0);
      const value = { bytes: next, keyVersion: result.keyVersion };
      material.set(reference, value);
      return value;
    },
  };
  const deny = async () => {
    throw new Error('The eID comparison does not expose that state operation');
  };
  return {
    call,
    secrets,
    store: {
      read: (...args) => call('read', args.slice(0, 2)),
      compareAndSet: (...args) => call('compareAndSet', args.slice(0, 4)),
      claimOnce: (...args) => call('claimOnce', args.slice(0, 3)),
      atomicBatch: deny,
      listByOwner: deny,
      bumpOwnerEpoch: deny,
      currentOwnerEpoch: deny,
    },
    close() {
      closed = true;
      for (const value of material.values()) value.bytes.fill(0);
      material.clear();
      ca.fill(0);
    },
  };
}

/** Stock OIDC verifies the protocol ceremony; it is not a replacement Italian federation implementation. */
export async function nativeItalianEid(fixture, mode = 'BASELINE') {
  const ports = await italianEidPorts(fixture, mode),
    pending = new Map();
  try {
    const signing = Buffer.from((await ports.secrets.get('signing')).bytes),
      decrypt = Buffer.from((await ports.secrets.get('decryption')).bytes);
    let key, decryption;
    try {
      key = await importPKCS8(signing.toString('utf8'), 'RS256');
      decryption = await Promise.all(
        ['RSA-OAEP-256', ...(fixture.system === 'cie' ? ['RSA-OAEP'] : [])].map((algorithm) =>
          importPKCS8(decrypt.toString('utf8'), algorithm).then((key) => ({
            key,
            alg: algorithm,
            kid: fixture.decryptionKid,
          })),
        ),
      );
    } finally {
      signing.fill(0);
      decrypt.fill(0);
    }
    const registration = fixture.profile.oidcRegistration;
    const config = new Configuration(
      {
        issuer: fixture.provider,
        authorization_endpoint: fixture.provider + '/authorize',
        token_endpoint: fixture.provider + '/token',
        userinfo_endpoint: fixture.provider + '/userinfo',
        authorization_response_iss_parameter_supported: true,
      },
      fixture.relyingParty,
      {
        redirect_uris: [fixture.profile.redirectUri],
        token_endpoint_auth_signing_alg: 'RS256',
        id_token_signed_response_alg: 'RS512',
        userinfo_signed_response_alg: 'RS512',
        userinfo_encrypted_response_alg: registration.userInfoEncryption.algorithm,
        userinfo_encrypted_response_enc: registration.userInfoEncryption.encryption,
        ...(registration.idTokenEncryption
          ? {
              id_token_encrypted_response_alg: registration.idTokenEncryption.algorithm,
              id_token_encrypted_response_enc: registration.idTokenEncryption.encryption,
            }
          : {}),
      },
      PrivateKeyJwt(key, {
        [modifyAssertion]: (_header, payload) => {
          payload.aud = fixture.provider + '/token';
        },
      }),
    );
    config.timeout = 5;
    setJwksCache(config, { jwks: fixture.protocolJwks, uat: Math.floor(Date.now() / 1000) });
    enableNonRepudiationChecks(config);
    enableDecryptingResponses(
      config,
      ['A256CBC-HS512', ...(fixture.system === 'cie' ? ['A128CBC-HS256'] : [])],
      ...decryption,
    );
    const service = {
      async begin() {
        await ports.call('authorizeBegin');
        assert.ok(pending.size < 16384, 'The native OIDC state capacity is exhausted');
        const state = randomBytes(32).toString('hex'),
          nonce = randomBytes(32).toString('hex'),
          verifier = randomPKCECodeVerifier();
        pending.set(state, { nonce, verifier });
        const redirect = await buildAuthorizationUrlWithJAR(
          config,
          {
            response_type: 'code',
            scope: 'openid',
            redirect_uri: fixture.profile.redirectUri,
            state,
            nonce,
            code_challenge: await calculatePKCECodeChallenge(verifier),
            code_challenge_method: 'S256',
            acr_values: 'https://www.spid.gov.it/SpidL2',
            prompt: 'consent',
            claims: JSON.stringify({ userinfo: { name: null } }),
          },
          key,
        );
        return { redirectUrl: redirect.href, transactionId: state };
      },
      async consume(incoming) {
        const url = new URL(incoming),
          state = url.searchParams.get('state'),
          previous = pending.get(state);
        assert.ok(previous, 'The native OIDC callback state is unknown or consumed');
        pending.delete(state);
        const tokens = await authorizationCodeGrant(
          config,
          url,
          {
            expectedState: state,
            expectedNonce: previous.nonce,
            pkceCodeVerifier: previous.verifier,
            idTokenExpected: true,
          },
          { redirect_uri: fixture.profile.redirectUri },
        );
        const claims = tokens.claims();
        assert.equal(claims.sub, 'owned-upstream-subject');
        assert.equal(claims.acr, 'https://www.spid.gov.it/SpidL2');
        const info = await fetchUserInfo(config, tokens.access_token, claims.sub);
        assert.equal(info.name, 'Owned Synthetic Account');
        return true;
      },
      async close() {
        pending.clear();
        ports.close();
      },
    };
    owned.set(service, { fixture, ports, mode, successful: 0, phase: { value: 'configuration' } });
    return service;
  } catch (error) {
    ports.close();
    throw error;
  }
}

/** Use only the owning public capability and a real canonical authentication service. */
export async function italianEidFramework(fixture, mode) {
  const [{ securityPlugin }, { cryptoPlugin }, spid, cie] = await Promise.all([
    import('@arkenivajs/security'),
    import('@arkenivajs/security-crypto'),
    import('@arkenivajs/identity-spid'),
    import('@arkenivajs/identity-cie'),
  ]);
  const ports = await italianEidPorts(fixture, mode),
    system = fixture.system;
  let app;
  const phase = { value: 'configuration' };
  const factory = system === 'spid' ? spid.spidPlugin : cie.ciePlugin;
  const publicKey = system === 'spid' ? spid.SPID_CAPABILITY : cie.CIE_CAPABILITY;
  const key = Symbol('owned-' + system + '-comparison');
  const settings = {
    profiles: [fixture.profile],
    stateEncryptionKeyRefs: ['state-encryption'],
    stateMacKeyRefs: ['state-mac'],
    stateStore: { store: ports.store, securityLevel: 'test-only', operationTimeoutMs: 10000 },
    secretProvider: ports.secrets,
    policy: { maxConcurrent: 8, timeoutMs: 10000, maxInputBytes: 65536, maxOutputBytes: 65536 },
    authority: {
      usage: 'test-only',
      async require(action, subject, context) {
        if (action === system + '.begin_authentication') {
          assert.equal(subject, undefined);
          await ports.call('authorizeBegin');
          return { issuer: fixture.relyingParty, subject: 'owned-ceremony-policy' };
        }
        assert.equal(action, system + '.consume_authentication');
        assert.equal(app.auth.isVerifiedTenant(context.tenant), true);
        assert.equal(subject.tenant, context.tenant);
        phase.value = 'authorize-consume';
        await ports.call('authorizeConsume');
        return subject;
      },
    },
    identityMappers: {
      'owned-accounts': {
        usage: 'test-only',
        async map(input) {
          phase.value = 'canonical-provider';
          const { bearer } = await ports.call('canonical', [input]);
          phase.value = 'canonical-verification';
          const identity = await app.auth.verifyBearer('Bearer ' + bearer);
          phase.value = 'tenant-resolution';
          const tenant = app.auth.tenantFrom(identity);
          return {
            issuer: identity.issuer,
            subject: identity.subject,
            tenant,
            assurance: input.assurance,
          };
        },
      },
    },
  };
  return {
    key,
    security: {
      issuer: fixture.origin + '/accounts',
      audience: 'api://owned-eid',
      algorithms: ['ES256'],
    },
    plugins: [
      securityPlugin({
        jwksUrl: fixture.origin + '/canonical-jwks',
        allowedJwksOrigins: [fixture.origin],
        allowInsecureLoopback: true,
      }),
      cryptoPlugin({
        secrets: ports.secrets,
        encryptionKeyRefs: ['state-encryption'],
        signingKeyRefs: ['state-mac'],
        policy: {
          maxConcurrent: 32,
          timeoutMs: 10000,
          maxInputBytes: 65536,
          maxOutputBytes: 65536,
        },
      }),
      factory(settings),
    ],
    configure(owner) {
      app = owner;
    },
    plugin: {
      id: system + '-comparison',
      version: '1.0.0',
      capabilities: new Set(),
      dependencies: [system],
      init(context) {
        const publicService = context.require(publicKey).forProfile(fixture.profile.profileId);
        const service = {
          begin: () =>
            publicService.beginAuthentication(
              { returnPath: '/owned-return', tenantId: 'owned-tenant', issuer: fixture.provider },
              system + '-l2',
            ),
          async consume(callback) {
            const identity = await publicService.consumeAuthentication(callback);
            assert.equal(identity.subject, 'owned-canonical-subject');
            assert.equal(identity.system, system);
            assert.equal(identity.claims.tenant_id, 'owned-tenant');
            assert.equal(identity.federationAssurance, system + '-l2');
            assert.deepEqual([...identity.attributes.name], ['Owned Synthetic Account']);
            return true;
          },
          verifyTrust: (statement) => publicService.verifyFederationTrust(statement),
        };
        owned.set(service, { fixture, ports, mode, successful: 0, phase });
        context.provide(key, service);
      },
      close() {},
    },
    dispose: () => ports.close(),
  };
}

export async function italianEidCycle(service) {
  const state = owned.get(service);
  assert.ok(state);
  state.phase.value = 'begin';
  const login = await service.begin();
  state.phase.value = 'issue';
  const { callback } = await state.ports.call('issue', [login.redirectUrl]);
  state.phase.value = 'protocol-consume';
  await service.consume(callback);
  state.successful++;
  return { callback };
}

/** Counter reconciliation happens outside sampled work and never serializes callback material. */
export async function verifyItalianEid(service) {
  const state = owned.get(service);
  assert.ok(state);
  const before = await state.ports.call('counts'),
    { callback } = await italianEidCycle(service);
  const accepted = await state.ports.call('counts');
  assert.equal(accepted.acceptedTokens - before.acceptedTokens, 1);
  assert.equal(accepted.userInfoRequests - before.userInfoRequests, 1);
  state.phase.value = 'replay';
  await assert.rejects(service.consume(callback));
  const replayed = await state.ports.call('counts');
  assert.equal(replayed.tokenRequests, accepted.tokenRequests);
  assert.equal(replayed.userInfoRequests, accepted.userInfoRequests);
  let currentFederation = false;
  if (service.verifyTrust) {
    state.phase.value = 'current-trust';
    assert.equal(
      (await service.verifyTrust(await state.ports.call('providerConfiguration'))).trusted,
      true,
    );
    state.phase.value = 'invalid-trust';
    assert.equal((await service.verifyTrust('invalid-statement')).trusted, false);
    currentFederation = true;
  }
  state.beforeMeasured = replayed;
  return {
    nativeProtocol: true,
    currentSignedFederationChecked: currentFederation,
    canonicalFrameworkIdentity: state.mode !== 'BASELINE',
    singleUseCallback: true,
    oneTokenAndUserInfo: true,
    policyEquivalentBaseline: false,
  };
}

export async function recordItalianEidFailure(service, error, fallback = 'unknown') {
  const state = owned.get(service);
  let counts = {};
  try {
    if (state) counts = await state.ports.call('counts');
  } catch {
    /* The original failure remains authoritative. */
  }
  const diagnostic = italianEidDiagnostic(state?.phase.value ?? fallback, error, counts);
  try {
    await state?.ports.call('recordFailure', [diagnostic]);
  } catch {
    /* Diagnostic persistence cannot replace a failed control. */
  }
  return diagnostic;
}

export function markItalianEidPhase(service, stage) {
  const state = owned.get(service);
  if (state) state.phase.value = italianEidDiagnostic(stage).stage;
}
export function italianEidWorkloads(service) {
  return {
    authenticate: async () => {
      await italianEidCycle(service);
      return true;
    },
  };
}

/** Independent parent counters stay outside timed protocol work. */
export async function observeItalianEid(service) {
  const state = owned.get(service);
  assert.ok(state?.beforeMeasured);
  const current = await state.ports.call('counts');
  return Object.fromEntries(
    Object.entries(current).map(([key, value]) => [key, value - (state.beforeMeasured[key] ?? 0)]),
  );
}
export async function completeItalianEid(service, { measure, records }) {
  const state = owned.get(service);
  assert.ok(state?.beforeMeasured);
  const observed = await state.ports.call('counts'),
    expected = measure ? italianEidIterations + italianEidWarmupIterations : 0;
  assert.equal(observed.acceptedTokens - state.beforeMeasured.acceptedTokens, expected);
  assert.equal(observed.userInfoRequests - state.beforeMeasured.userInfoRequests, expected);
  if (measure) {
    assert.equal(records.length, 1);
    assert.equal(records[0].sampleCount, italianEidIterations);
    assert.equal(records[0].warmupIterations, italianEidWarmupIterations);
  }
  return {
    completedMeasuredCeremonies: measure ? italianEidIterations : 0,
    warmupCeremonies: measure ? italianEidWarmupIterations : 0,
    actualTokenResponses: observed.acceptedTokens - state.beforeMeasured.acceptedTokens,
    actualUserInfoResponses: observed.userInfoRequests - state.beforeMeasured.userInfoRequests,
    stateProvider: 'bounded-test-memory',
    durableStateMeasured: false,
    policyEquivalentBaseline: false,
  };
}

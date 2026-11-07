// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { SAML, ValidateInResponseTo } from '@node-saml/node-saml';
import {
  italianEidPorts,
  italianEidFramework,
  markItalianEidPhase,
} from './italian-eid-workload.mjs';

const owners = new WeakMap();

/** Native SAML verifies real signed protocol data, not complete Italian registry/profile policy. */
export async function nativeItalianSpidSaml(fixture) {
  const ports = await italianEidPorts(fixture, 'BASELINE'),
    pending = new Set();
  try {
    const key = (await ports.secrets.get('signing')).bytes.toString('utf8'),
      cert = (await ports.secrets.get('certificate')).bytes.toString('utf8');
    let nextId;
    const saml = new SAML({
      issuer: fixture.profile.entityId,
      callbackUrl: fixture.profile.redirectUri,
      entryPoint: fixture.provider + '/login',
      audience: fixture.profile.entityId,
      idpIssuer: fixture.provider,
      idpCert: fixture.idpCertificate,
      privateKey: key,
      publicCert: cert,
      signatureAlgorithm: 'sha256',
      digestAlgorithm: 'sha256',
      validateInResponseTo: ValidateInResponseTo.always,
      acceptedClockSkewMs: 0,
      maxAssertionAgeMs: 300000,
      requestIdExpirationPeriodMs: 300000,
      wantAssertionsSigned: true,
      wantAuthnResponseSigned: true,
      authnRequestBinding: 'HTTP-Redirect',
      identifierFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
      authnContext: ['https://www.spid.gov.it/SpidL2'],
      racComparison: 'minimum',
      forceAuthn: true,
      generateUniqueId: () => nextId,
    });
    return {
      async begin() {
        await ports.call('authorizeBegin');
        assert.ok(pending.size < 16384);
        nextId = '_' + randomBytes(20).toString('hex');
        const id = nextId;
        pending.add(id);
        return {
          transactionId: randomBytes(32).toString('hex'),
          redirectUrl: await saml.getAuthorizeUrlAsync(id, undefined, {}),
        };
      },
      async consume(callback) {
        assert.equal(
          pending.delete(callback.relayState),
          true,
          'The native SAML callback is unknown or already consumed',
        );
        const result = await saml.validatePostResponseAsync({
          SAMLResponse: callback.samlResponse,
          RelayState: callback.relayState,
        });
        assert.equal(result.loggedOut, false);
        assert.equal(result.profile.nameID, 'owned-upstream-subject');
        assert.equal(result.profile.issuer, fixture.provider);
        return true;
      },
      close() {
        pending.clear();
        ports.close();
      },
    };
  } catch (error) {
    ports.close();
    throw error;
  }
}

/** The existing adapter composes only public SPID, crypto and canonical-authentication capabilities. */
export const italianSpidSamlFramework = italianEidFramework;

export async function bindItalianSpidSaml(service, fixture, mode) {
  const ports = await italianEidPorts(fixture, mode);
  owners.set(service, { ports, fixture, mode });
  return () => {
    ports.close();
    owners.delete(service);
  };
}

export async function italianSpidSamlCycle(service) {
  const state = owners.get(service);
  assert.ok(state);
  markItalianEidPhase(service, 'begin');
  const login = await service.begin();
  markItalianEidPhase(service, 'issue');
  const { callback } = await state.ports.call('issue', [login]);
  markItalianEidPhase(service, 'protocol-consume');
  await service.consume(callback);
  return callback;
}

export async function verifyItalianSpidSaml(service) {
  const state = owners.get(service);
  assert.ok(state);
  const before = await state.ports.call('counts'),
    callback = await italianSpidSamlCycle(service),
    accepted = await state.ports.call('counts');
  assert.equal(accepted.signedRedirects - before.signedRedirects, 1);
  assert.equal(accepted.issuedResponses - before.issuedResponses, 1);
  assert.equal(
    accepted.canonicalTokens - before.canonicalTokens,
    state.mode === 'BASELINE' ? 0 : 1,
  );
  markItalianEidPhase(service, 'replay');
  await assert.rejects(service.consume(callback));
  const replayed = await state.ports.call('counts');
  assert.equal(replayed.canonicalTokens, accepted.canonicalTokens);
  assert.equal(replayed.issuedResponses, accepted.issuedResponses);
  if (service.verifyTrust) {
    markItalianEidPhase(service, 'current-trust');
    assert.equal(
      (await service.verifyTrust(await state.ports.call('providerConfiguration'))).trusted,
      true,
    );
    markItalianEidPhase(service, 'invalid-trust');
    assert.equal((await service.verifyTrust('<invalid/>')).trusted, false);
  }
  state.beforeMeasured = await state.ports.call('counts');
  return {
    signedRedirectVerifiedByIssuer: true,
    doubleSignedPostResponse: true,
    oneUseCallback: true,
    canonicalFrameworkIdentity: state.mode !== 'BASELINE',
    registeredSpidProfile: state.mode !== 'BASELINE',
    policyEquivalentBaseline: false,
  };
}

export async function observeItalianSpidSaml(service) {
  const state = owners.get(service);
  assert.ok(state?.beforeMeasured);
  const current = await state.ports.call('counts');
  return Object.fromEntries(
    Object.entries(current).map(([key, value]) => [key, value - (state.beforeMeasured[key] ?? 0)]),
  );
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { captureFile } from '../../scripts/file-capture.mjs';

const stages = new Set([
  'configuration',
  'startup',
  'begin',
  'issue',
  'protocol-consume',
  'canonical-provider',
  'canonical-verification',
  'tenant-resolution',
  'authorize-consume',
  'replay',
  'current-trust',
  'invalid-trust',
  'verification',
  'warmup',
  'measurement',
  'counters',
  'flush',
  'complete',
  'unknown',
]);
const codes = new Set([
  'ERR_ASSERTION',
  'EK_EID_FEDERATION',
  'EK_EID_ASSURANCE',
  'EK_EID_PROFILE',
  'EK_BACKEND_UNAVAILABLE',
  'EK_TIMEOUT',
  'EK_ABORTED',
  'EK_RESOURCE_CLOSED',
  'EK_AUTH_REQUIRED',
  'EK_AUTH_INVALID',
  'EK_AUTH_FORBIDDEN',
  'EK_TENANT_UNVERIFIED',
  'EK_CONFIG_INVALID',
  'ERR_JWT_CLAIM_VALIDATION_FAILED',
  'ERR_JWS_SIGNATURE_VERIFICATION_FAILED',
  'ERR_JWKS_NO_MATCHING_KEY',
  'OAUTH_INVALID_RESPONSE',
  'OAUTH_DECRYPTION_FAILED',
  'OAUTH_RESPONSE_BODY_ERROR',
]);
const counterNames = new Set([
  'signedRequests',
  'tokenRequests',
  'acceptedTokens',
  'userInfoRequests',
  'metadataRequests',
  'statusRequests',
  'canonicalTokens',
  'providerFailures',
  'reads',
  'creates',
  'claims',
  'deniedClaims',
  'secretReads',
  'authorizations',
  'mappings',
  'pendingCodes',
  'activeRequests',
  'signedRedirects',
  'issuedResponses',
]);

/** Diagnostics accept finite categories and counters, never exception messages or arbitrary properties. */
export function italianEidDiagnostic(stage, error, counters = {}) {
  const observed = {};
  for (const [name, value] of Object.entries(counters)) {
    assert.ok(counterNames.has(name) && Number.isSafeInteger(value) && value >= 0);
    observed[name] = value;
  }
  return {
    stage: stages.has(stage) ? stage : 'unknown',
    errorCode: codes.has(error?.code) ? error.code : 'other',
    counters: observed,
  };
}

/** Include owned safe file contents in the test reporter before its temporary output is retired. */
export async function retainedItalianEidEvidence(directory, privateValues = []) {
  let names;
  try {
    names = await readdir(directory);
  } catch (error) {
    if (error.code === 'ENOENT') return { files: [] };
    throw error;
  }
  const files = [];
  let total = 0;
  for (const name of names.sort()) {
    if (
      !/^(?:(?:report|failure|protocol-observation|diagnostic-report)\.json|(?:measured-|calibration-[0-3]-)(?:baseline|framework|standard|detailed)-observations\.json)$/.test(
        name,
      )
    )
      continue;
    assert.ok(files.length < 32);
    const captured = await captureFile(
      join(directory, name),
      1048576,
      'Unsafe identity diagnostic artifact',
    );
    try {
      total += captured.bytes.length;
      assert.ok(total <= 2097152);
      const encoded = captured.bytes.toString('utf8');
      for (const value of privateValues)
        assert.equal(
          encoded.includes(value),
          false,
          'Private identity data reached retained diagnostics',
        );
      assert.doesNotMatch(
        encoded,
        /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|"(?:samlResponse|redirectUrl|access_token|id_token)"\s*:/,
      );
      files.push({ name, contents: JSON.parse(encoded) });
    } finally {
      captured.bytes.fill(0);
    }
  }
  return { validation: 'UNVERIFIED', releaseGate: false, files };
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';
import { certificatePrivacyCorpus } from '../x509-privacy.mjs';
import { countSensitiveValues } from '../mfa-privacy.mjs';

test('Certificate guards detect native and normalized leaf and root identities without storing those values', () => {
  // Independent public trust-store records exercise corpus collection, not chain trust.
  const certificates = rootCertificates.slice(0, 2).map((pem) => new X509Certificate(pem)),
    fixture = { leafDer: certificates[0].raw, rootDer: certificates[1].raw },
    corpus = certificatePrivacyCorpus(fixture);
  assert.ok([...corpus].every((value) => /^[a-f0-9]{64}$/.test(value)));
  for (const certificate of certificates)
    for (const value of [
      certificate.subject,
      certificate.issuer,
      certificate.fingerprint256,
      certificate.fingerprint512,
      certificate.fingerprint256.replaceAll(':', '').toLowerCase(),
      certificate.fingerprint512.replaceAll(':', '').toLowerCase(),
      certificate.validFromDate.toISOString(),
      certificate.validToDate.toISOString(),
      ...['hex', 'base64', 'base64url'].map((encoding) => certificate.raw.toString(encoding)),
    ]) {
      assert.ok(countSensitiveValues({ leaked: value }, corpus) > 0);
      assert.equal(corpus.has(value), false);
    }
  assert.equal(
    countSensitiveValues({ operation: 'parse', completed: 10, algorithm: 'rsa' }, corpus),
    0,
  );
});

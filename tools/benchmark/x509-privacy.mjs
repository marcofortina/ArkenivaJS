// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { X509Certificate } from 'node:crypto';
import { fingerprint } from './mfa-privacy.mjs';

/** Keep comparison hashes in memory, including the normalized public API representation. */
export function certificatePrivacyCorpus(fixture) {
  const corpus = new Set([fingerprint('localhost')]);
  for (const bytes of [fixture.leafDer, fixture.rootDer]) {
    const certificate = new X509Certificate(bytes);
    for (const value of [
      certificate.subject,
      certificate.issuer,
      certificate.subjectAltName,
      certificate.fingerprint256,
      certificate.fingerprint512,
      certificate.fingerprint256.replaceAll(':', '').toLowerCase(),
      certificate.fingerprint512.replaceAll(':', '').toLowerCase(),
      certificate.validFromDate.toISOString(),
      certificate.validToDate.toISOString(),
    ])
      if (value) corpus.add(fingerprint(value));
    for (const encoding of ['hex', 'base64', 'base64url'])
      corpus.add(fingerprint(Buffer.from(bytes).toString(encoding)));
  }
  return corpus;
}

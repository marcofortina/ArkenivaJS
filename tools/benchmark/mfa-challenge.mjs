// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { fingerprint } from './mfa-privacy.mjs';

/** Prepare the same durable state SPI workload for every MFA observation mode. */
export function createChallengeStoreScenario(fixture, stateStore, initialOwner, remember) {
  let owner = initialOwner;
  return {
    id: 'challenge.store',
    async prepare(index) {
      if (index % 5 === 0) owner = await fixture.subject();
      const now = fixture.clock(),
        id = remember(randomBytes(32).toString('base64url'));
      const record = {
        id,
        purpose: 'webauthn-authenticate',
        issuer: owner.issuer,
        subject: owner.subject,
        tenantId: owner.tenant.tenantId,
        primarySessionId: owner.primarySessionId,
        rpId: fixture.settings.rpId,
        challengeDigest: fingerprint(randomBytes(32)),
        createdAt: new Date(now).toISOString(),
        expiresAt: new Date(now + 300000).toISOString(),
      };
      const binding = {
        id,
        purpose: record.purpose,
        issuer: record.issuer,
        subject: record.subject,
        tenantId: record.tenantId,
        primarySessionId: record.primarySessionId,
        rpId: record.rpId,
        now: new Date(now).toISOString(),
      };
      return {
        owner: owner,
        bytes: Buffer.byteLength(JSON.stringify(record)),
        claimAgain: () => stateStore.claimChallenge(binding),
        call: async () => {
          await stateStore.createChallenge(record);
          const claimed = await stateStore.claimChallenge(binding);
          assert.ok(claimed, 'The durable challenge must be claimed exactly once');
          return null;
        },
      };
    },
  };
}

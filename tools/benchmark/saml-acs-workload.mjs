// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { signedResponse, isSamlReplayRejection } from './saml-workload.mjs';

/** Prepare unique signed responses before measuring only ACS consumption and identity checks. */
export async function prepareSamlAcs(service, fixture, count = 120) {
  assert.ok(Number.isSafeInteger(count) && count >= 1 && count <= 120);
  const pending = [],
    ids = new Set(),
    preparationStarted = performance.now();
  let bytes = 0,
    verified = 0,
    active = false,
    closed = false,
    replay;
  const close = () => {
    closed = true;
    pending.length = 0;
    ids.clear();
    replay = undefined;
  };
  try {
    for (let index = 0; index < count; index++) {
      const transfer = await service.beginLogin({ returnPath: '/app' });
      assert.equal(ids.has(transfer.requestId), false);
      ids.add(transfer.requestId);
      const response = await signedResponse(fixture, transfer, 'healthy');
      assert.equal(typeof response, 'string');
      assert.ok(response.length > 0 && response.length <= 524288);
      bytes += Buffer.byteLength(response);
      assert.ok(bytes <= 8 * 1024 * 1024, 'The private SAML response corpus exceeds its bound');
      pending.push({
        context: { inResponseTo: transfer.requestId, relayState: transfer.requestId },
        response,
      });
    }
    ids.clear();
  } catch (cause) {
    close();
    throw cause;
  }
  const preparationElapsedMs = performance.now() - preparationStarted;
  return {
    workload: {
      async signedPostResponseVerification() {
        try {
          assert.equal(closed, false);
          assert.equal(active, false);
          assert.ok(pending.length > 0, 'The prepared SAML response corpus is exhausted');
          active = true;
          const item = pending.shift(),
            identity = await service.consumeResponse(item.context, item.response);
          assert.equal(closed, false);
          assert.equal(identity.subject, 'synthetic-account');
          assert.equal(identity.issuer, 'https://idp.fixture.invalid/entity');
          assert.equal(identity.assurance, 'single-factor');
          assert.deepEqual([...identity.scopes], []);
          assert.deepEqual([...identity.attributes.tenant_id], ['untrusted-tenant-hint']);
          assert.equal(identity.claims?.tenant_id, undefined);
          replay = item;
          verified++;
          return true;
        } catch (cause) {
          close();
          throw cause;
        } finally {
          active = false;
        }
      },
    },
    async complete(expected) {
      try {
        assert.equal(closed, false);
        assert.equal(active, false);
        assert.equal(expected, count);
        assert.equal(verified, count);
        assert.equal(pending.length, 0);
        assert.ok(replay);
        closed = true;
        await assert.rejects(
          service.consumeResponse(replay.context, replay.response),
          isSamlReplayRejection,
        );
        return {
          preparedSignedResponses: count,
          verifiedSignedResponses: verified,
          actualPreparationIdpRequests: count,
          preparationElapsedMs,
          preparedResponseBytes: bytes,
          replayRejected: true,
          tenantHintNotTrusted: true,
          retainedPrivateResponsesAfterCompletion: 0,
          retainedCorrelationIdentifiers: 0,
          activeCallbacks: 0,
          durableReplayStore: false,
        };
      } finally {
        close();
      }
    },
    close,
  };
}

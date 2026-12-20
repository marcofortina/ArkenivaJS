// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { isDeepStrictEqual } from 'node:util';
import { quantile } from './http-analysis.mjs';
import { signedResponse } from './saml-workload.mjs';

export const samlAcsWindowOperations = Object.freeze(['signedPostRoundTrip']);

/** Check each offered federation exchange and retain separate numeric ACS timings. */
export function samlAcsWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const operation = samlAcsWindowOperations[0],
    identifiers = new Set(),
    samples = [];
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    responseBytes = 0,
    active = false,
    closed = false,
    replay;
  const close = () => {
    closed = true;
    replay = undefined;
    identifiers.clear();
    samples.length = 0;
  };
  return {
    workload: {
      async [operation]() {
        try {
          assert.equal(closed, false);
          assert.equal(selected, true);
          assert.equal(active, false);
          assert.ok(started < maxCalls, 'The SAML exchange observation capacity is exceeded');
          started++;
          active = true;
          // Retire the preceding body before preparing the next unique exchange.
          replay = undefined;
          const transfer = await service.beginLogin({ returnPath: '/app' });
          assert.equal(closed, false);
          assert.equal(transfer.binding, 'redirect');
          assert.ok(
            typeof transfer.requestId === 'string' && /^_[a-f0-9]{32,40}$/.test(transfer.requestId),
          );
          assert.equal(identifiers.has(transfer.requestId), false);
          identifiers.add(transfer.requestId);
          const response = await signedResponse(fixture, transfer, 'healthy');
          assert.equal(closed, false);
          assert.ok(typeof response === 'string' && response.length > 0);
          const bytes = Buffer.byteLength(response);
          assert.ok(bytes <= 524288, 'The private SAML response exceeds its bound');
          const context = { inResponseTo: transfer.requestId, relayState: transfer.requestId },
            began = performance.now(),
            identity = await service.consumeResponse(context, response),
            elapsedMs = performance.now() - began;
          assert.equal(closed, false);
          assert.ok(
            identity.subject === 'synthetic-account' &&
              identity.issuer === 'https://idp.fixture.invalid/entity' &&
              identity.assurance === 'single-factor' &&
              isDeepStrictEqual([...identity.scopes], []) &&
              isDeepStrictEqual([...identity.attributes.tenant_id], ['untrusted-tenant-hint']) &&
              identity.claims?.tenant_id === undefined,
            'The verified SAML identity does not match the owned fixture',
          );
          assert.ok(Number.isFinite(elapsedMs) && elapsedMs >= 0);
          samples.push(elapsedMs);
          responseBytes += bytes;
          replay = { context, response };
          finished++;
          return true;
        } catch (cause) {
          close();
          throw cause;
        } finally {
          active = false;
        }
      },
    },
    validate(name) {
      assert.equal(closed, false);
      assert.equal(name, operation);
      selected = true;
      return (value) => {
        try {
          assert.equal(closed, false);
          assert.ok(checked < finished);
          assert.equal(value, true);
          checked++;
        } catch (cause) {
          close();
          throw cause;
        }
      };
    },
    async complete(records) {
      try {
        assert.equal(closed, false);
        assert.equal(active, false);
        closed = true;
        assert.equal(records.length, 1);
        const row = records[0],
          expected = row.helperCalls + row.warmupHelperCalls;
        assert.equal(row.operation, operation);
        for (const count of [row.helperCalls, row.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        for (const count of [started, finished, checked, identifiers.size, samples.length])
          assert.equal(count, expected);
        assert.ok(replay);
        await assert.rejects(
          service.consumeResponse(replay.context, replay.response),
          (error) =>
            error?.code === 'EK_SAML_REPLAY' ||
            (error?.name === 'Error' && error.message === 'InResponseTo is not valid'),
        );
        assert.equal(identifiers.size, expected);
        assert.equal(samples.length, expected);
        const steady = samples.slice(row.warmupHelperCalls);
        return {
          verifiedSignedExchanges: finished,
          checkedSignedExchanges: checked,
          actualOfferedIdpRequests: finished,
          acsVerificationLatencyMs: {
            sampleCount: steady.length,
            warmupSampleCount: row.warmupHelperCalls,
            raw: steady,
            p50: quantile(steady, 0.5),
            p95: quantile(steady, 0.95),
            p99: quantile(steady, 0.99),
          },
          signedResponseBytes: responseBytes,
          maximumPendingPrivateResponses: 1,
          privateCorrelationCapacity: maxCalls,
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

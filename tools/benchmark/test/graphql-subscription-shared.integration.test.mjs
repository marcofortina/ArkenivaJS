// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  sharedFixtureConfiguration,
  sharedProfiles,
} from '../graphql-subscription-shared-policy.mjs';

test(
  'Production shared mTLS NATS crosses real WSS processes and retires restart/uncertainty owners in all profiles',
  { timeout: 500000 },
  async (t) => {
    sharedFixtureConfiguration(process.env);
    const parent = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-integration-')),
      output = join(parent, 'evidence');
    let accepted = false;
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../graphql-subscription-shared.mjs', import.meta.url)),
          '--verify',
          '--output',
          output,
        ],
        { env: process.env, timeout: 480000, maxBuffer: 65536 },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.verified, true);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.deepEqual(
        report.profiles.map((row) => row.mode),
        sharedProfiles,
      );
      assert.equal(report.sampleCount, 44);
      for (const profile of report.profiles) {
        const rows = (await readFile(join(output, profile.mode, 'delivery.jsonl'), 'utf8'))
          .trim()
          .split('\n')
          .map(JSON.parse);
        assert.equal(rows.length, 11);
        assert.equal(rows.filter((row) => row.publisherPid !== row.receiverPid).length, 5);
        assert.equal(profile.result.sampleCount, 11);
        assert.equal(profile.result.distinctProcesses, 3);
        assert.equal(profile.result.allChildrenRetired, true);
        assert.deepEqual(profile.result.cleanupErrors, []);
        assert.equal(profile.result.publicationAttempts, 6);
        assert.equal(profile.result.uncertainPublicationAttempts, 1);
        assert.equal(profile.result.automaticBusinessRetries, 0);
        assert.equal(profile.supervisorResource.remainingOwnedProcesses, 0);
        assert.ok(
          profile.result.pods.every(
            (pod) =>
              pod.environment === 'production' &&
              pod.source.active === 0 &&
              pod.bus.subscriptions === 0 &&
              pod.physicalConnections === 0 &&
              pod.resource.gcDelivery.observerDisconnected,
          ),
        );
      }
      accepted = true;
    } finally {
      if (accepted) await rm(parent, { recursive: true, force: true });
      else t.diagnostic('Failed private shared-NATS evidence retained at ' + parent);
    }
  },
);

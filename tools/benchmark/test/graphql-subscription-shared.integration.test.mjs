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
  sharedLoadPlan,
} from '../graphql-subscription-shared-policy.mjs';

for (const connections of [4, 100])
  test(
    `Production shared mTLS NATS verifies ${connections} actual WSS peers through idle, delivery and receiver restart`,
    { timeout: 500000 },
    async (t) => {
      sharedFixtureConfiguration(process.env);
      const parent = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-integration-')),
        output = process.env.ARKENIVA_SHARED_TEST_DIRECTORY
          ? join(process.env.ARKENIVA_SHARED_TEST_DIRECTORY, 'connections-' + connections)
          : join(parent, 'evidence'),
        plan = sharedLoadPlan(connections);
      let accepted = false;
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../graphql-subscription-shared.mjs', import.meta.url)),
            '--verify',
            '--output',
            output,
            '--connections',
            String(connections),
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
        assert.equal(report.loadProfile.connections, connections);
        assert.equal(report.sampleCount, 4 * plan.expectedDeliveriesPerProfile);
        for (const profile of report.profiles) {
          const rows = (await readFile(join(output, profile.mode, 'delivery.jsonl'), 'utf8'))
            .trim()
            .split('\n')
            .map(JSON.parse);
          assert.equal(rows.length, plan.expectedDeliveriesPerProfile);
          assert.equal(
            rows.filter((row) => row.publisherPid !== row.receiverPid).length,
            plan.expectedCrossProcessDeliveriesPerProfile,
          );
          assert.ok(rows.every((row) => row.actorSlot === row.receiverActor));
          assert.equal(profile.result.sampleCount, plan.expectedDeliveriesPerProfile);
          assert.equal(profile.result.idleObservation.physicalConnections, connections);
          assert.ok(profile.result.idleObservation.elapsedMs >= plan.idleMilliseconds);
          assert.equal(
            profile.result.idleObservation.received + profile.result.idleObservation.errors,
            0,
          );
          assert.equal(profile.result.clients.length, connections + plan.connectionsPerPod);
          assert.ok(
            profile.result.clients.every(
              (client) => client.physicalConnections === 0 && client.errors === 0,
            ),
          );
          assert.equal(profile.result.distinctProcesses, plan.applicationPods + 1);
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

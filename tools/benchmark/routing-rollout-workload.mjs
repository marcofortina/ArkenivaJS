// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { request } from 'node:https';
import { open, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  routingRolloutSnapshot,
  routingRolloutFacts,
  assertRoutingRolloutSnapshot,
  rolloutActionPath,
  rolloutHoldPath,
} from './routing-rollout-corpus.mjs';

const safeCode = (error) =>
  typeof error?.code === 'string' &&
  /^(?:(?:EK|ERR)_[A-Z_]{1,64}|ECONNREFUSED|ECONNRESET|EPIPE|ETIMEDOUT)$/.test(error.code)
    ? error.code
    : 'OTHER';
const timeout = async (pending, ms = 10000) => {
  let timer;
  try {
    return await Promise.race([
      pending,
      new Promise((_done, reject) => {
        timer = setTimeout(
          () =>
            reject(
              Object.assign(new Error('Owned rollout deadline expired'), {
                code: 'ERR_ROLLOUT_TIMEOUT',
              }),
            ),
          ms,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};

/** One actual TLS request; settlement includes both request and socket retirement. */
async function exchange(
  origin,
  fixture,
  path,
  { actor = 0, token, body, wrongName = false, untrusted = false } = {},
) {
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  const assertion = token ?? [fixture.token, fixture.otherToken, fixture.emptyToken][actor];
  return new Promise((resolve, reject) => {
    let socket,
      response,
      failure,
      requestClosed = false,
      socketClosed = false,
      authorized = false;
    const started = performance.now();
    const settle = () => {
      if (!requestClosed || !socketClosed) return;
      if (failure) reject(failure);
      else if (response)
        resolve({
          ...response,
          elapsedMs: performance.now() - started,
          tlsAuthorized: authorized,
          requestClosed: true,
          socketClosed: true,
        });
      else reject(new Error('Owned response closed before completion'));
    };
    const outgoing = request(
      new URL(path, origin),
      {
        method: body ? 'POST' : 'GET',
        agent: false,
        ca: untrusted ? [] : Buffer.from(fixture.ca, 'base64'),
        servername: wrongName ? 'wrong.invalid' : 'localhost',
        minVersion: 'TLSv1.3',
        rejectUnauthorized: true,
        signal: AbortSignal.timeout(10000),
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer ' + assertion,
          'x-tenant-id': fixture.otherTenant,
        },
      },
      (incoming) => {
        const chunks = [];
        let bytes = 0;
        incoming.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > 16384)
            outgoing.destroy(new Error('Owned rollout response exceeded capacity'));
          else chunks.push(chunk);
        });
        incoming.once('error', (error) => {
          failure ??= error;
          outgoing.destroy();
        });
        incoming.once('end', () => {
          try {
            assert.equal(incoming.httpVersion, '1.1');
            response = {
              status: incoming.statusCode,
              headers: incoming.headers,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            };
          } catch (error) {
            failure ??= error;
            outgoing.destroy();
          }
        });
      },
    );
    outgoing.once('socket', (value) => {
      socket = value;
      socket.once('secureConnect', () => {
        try {
          assert.equal(socket.authorized, true);
          assert.equal(socket.getProtocol(), 'TLSv1.3');
          authorized = true;
        } catch (error) {
          failure ??= error;
          outgoing.destroy();
        }
      });
      socket.once('close', () => {
        socketClosed = true;
        settle();
      });
    });
    outgoing.once('error', (error) => {
      failure ??= error;
    });
    outgoing.once('close', () => {
      requestClosed = true;
      if (!socket) socketClosed = true;
      settle();
    });
    outgoing.end(body ? JSON.stringify(body) : undefined);
  });
}

/** Operator IPC controls only this owned child; no public administration endpoint exists. */
function spawnPod() {
  const child = fork(new URL('./routing-rollout-pod.mjs', import.meta.url), [], {
    execArgv: [],
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  });
  const pending = new Map();
  let ordinal = 0,
    stderrBytes = 0,
    held = false,
    heldResolve,
    exited = false;
  const heldPromise = new Promise((resolve) => {
    heldResolve = resolve;
  });
  const completed = new Promise((resolve) =>
    child.once('close', (exitCode, signal) => {
      exited = true;
      for (const entry of pending.values())
        entry.reject(new Error('Owned rollout child closed before its reply'));
      pending.clear();
      resolve({ pid: child.pid, exitCode, signal });
    }),
  );
  child.stderr.on('data', (chunk) => {
    stderrBytes += chunk.length;
    if (stderrBytes > 65536) child.kill('SIGTERM');
  });
  child.on('message', (message) => {
    if (message?.event === 'held') {
      held = true;
      heldResolve();
      return;
    }
    const entry = pending.get(message?.id);
    if (!entry) return;
    pending.delete(message.id);
    if (message.ok) entry.resolve(message.result);
    else
      entry.reject(
        Object.assign(new Error('Owned pod operation failed'), { code: message.errorCode }),
      );
  });
  child.on('error', (error) => {
    for (const entry of pending.values()) entry.reject(error);
    pending.clear();
  });
  const command = async (name, input) => {
    assert.equal(exited, false);
    assert.ok(pending.size < 16);
    const id = ++ordinal;
    try {
      return await timeout(
        new Promise((resolve, reject) => {
          pending.set(id, { resolve, reject });
          child.send({ id, command: name, ...(input ? { input } : {}) }, (error) => {
            if (error) {
              pending.delete(id);
              reject(error);
            }
          });
        }),
      );
    } finally {
      pending.delete(id);
    }
  };
  return {
    child,
    command,
    held: () => (held ? Promise.resolve() : timeout(heldPromise, 5000)),
    completed,
    exited: () => exited,
    stderrBytes: () => stderrBytes,
  };
}

/** Finite immutable-snapshot rollout; raw receipts and milestones survive any later failure. */
export async function runRoutingRolloutScenario(input) {
  const { fixture, directory, metadata } = input,
    pods = [],
    requests = [],
    milestones = [],
    finalPods = [],
    cleanupFailures = [];
  const registryPath = join(directory, 'active-registry.json');
  let raw,
    stage = 'registry',
    failure,
    rawBytes = 0,
    journalTail = Promise.resolve();
  const journalPath = join(directory, 'requests.jsonl');
  const snapshots = [1, 2, 3].map((generation) => routingRolloutSnapshot(fixture, generation)),
    facts = snapshots.map(routingRolloutFacts);
  assert.equal(new Set(facts.map((item) => item.bootstrapCatalogSha256)).size, 1);
  const save = async (name, value) =>
    writeFile(join(directory, name), JSON.stringify({ ...metadata, ...value }, null, 2) + '\n', {
      flag: 'wx',
      mode: 0o600,
    });
  const journal = (row) =>
    (journalTail = journalTail.then(async () => {
      assert.ok(requests.length < 256);
      const encoded = Buffer.from(JSON.stringify(row) + '\n');
      rawBytes += encoded.length;
      assert.ok(rawBytes <= 262144);
      await raw.writeFile(encoded);
      await raw.sync();
      requests.push(row);
    }));
  const activate = async (generation) => {
    const body = JSON.stringify(snapshots[generation - 1]) + '\n';
    assert.ok(Buffer.byteLength(body) <= 65536);
    await writeFile(join(directory, 'registry-r' + generation + '.json'), body, {
      flag: 'wx',
      mode: 0o600,
    });
    const temporary = join(directory, 'activation-' + generation + '.tmp');
    await writeFile(temporary, body, { flag: 'wx', mode: 0o600 });
    await rename(temporary, registryPath);
  };
  const start = async (slot, expectedGeneration) => {
    const expected = facts[expectedGeneration - 1];
    const handle = spawnPod();
    pods.push(handle);
    const ready = await handle.command('start', { slot, fixture, registryPath });
    assert.equal(ready.pid, handle.child.pid);
    assert.notEqual(ready.pid, process.pid);
    assert.equal(ready.state, 'READY');
    assert.equal(ready.providerLoads, 1);
    assert.equal(ready.listeningEvents, 1);
    assertRoutingRolloutSnapshot(ready, expected);
    assert.equal(
      ready.podSourceSha256,
      metadata.sourceFilesSha256['tools/benchmark/routing-rollout-pod.mjs'],
    );
    Object.assign(handle, {
      slot,
      origin: ready.origin,
      revision: expected.revision,
      generation: expected.activationGeneration,
      expected,
    });
    await save('pod-' + slot + '-ready.json', {
      pod: { ...ready, origin: undefined },
      operatorExpectedSnapshot: expected,
      status: 'UNVERIFIED',
    });
    return handle;
  };
  const call = async (pod, actor, kind = 'dispatch', options = {}) => {
    const path =
      kind === 'capabilities'
        ? '/api/tenant/capabilities'
        : kind === 'hold'
          ? rolloutHoldPath
          : rolloutActionPath;
    const response = await exchange(pod.origin, fixture, path, {
      actor,
      ...(kind === 'capabilities'
        ? {}
        : {
            body: {
              amount: 7,
              tenantHint: fixture.otherTenant,
              implementationHint: fixture.implementationHint,
            },
          }),
      ...options,
    });
    await journal({
      pod: pod.slot,
      revision: pod.revision,
      activationGeneration: pod.generation,
      actorSlot: actor,
      kind,
      status: response.status,
      version: response.body.version ?? null,
      ownerSlot: response.body.ownerSlot ?? null,
      elapsedMs: response.elapsedMs,
      tlsAuthorized: response.tlsAuthorized,
      physicalClosed: response.requestClosed && response.socketClosed,
    });
    return response;
  };
  const dispatch = async (pod, actor) => {
    const response = await call(pod, actor),
      missing = (actor === 2 && pod.generation === 1) || (actor === 1 && pod.generation === 3);
    assert.equal(response.status, missing ? 404 : 200);
    if (!missing) {
      const version = actor === 1 && pod.generation >= 2 ? 2 : 1;
      assert.deepEqual(response.body, {
        version,
        ownerSlot: actor,
        total: 7 * (version === 1 ? 2 : 3),
      });
    }
    return response;
  };
  const checkPod = async (pod) => {
    for (const actor of [0, 1, 2]) {
      const response = await call(pod, actor, 'capabilities');
      assert.equal(response.status, 200);
      assert.equal(response.body.revision, pod.revision);
      assert.equal(response.body.activationGeneration, pod.generation);
      assert.equal(response.headers['cache-control'], 'private, no-store');
      assert.match(response.headers.vary, /Authorization/i);
      const expected =
        (actor === 2 && pod.generation === 1) || (actor === 1 && pod.generation === 3)
          ? []
          : actor === 0
            ? ['rollout.action', 'rollout.hold']
            : ['rollout.action'];
      assert.deepEqual(
        response.body.capabilities.map((row) => row.operationId),
        expected,
      );
      assert.ok(
        response.body.capabilities.every(
          (row) => Object.keys(row).sort().join(',') === 'label,method,operationId,path',
        ),
      );
      await dispatch(pod, actor);
    }
    const snapshot = await pod.command('snapshot');
    assertRoutingRolloutSnapshot(snapshot, pod.expected);
    assert.equal(snapshot.providerLoads, 1);
    assert.equal(snapshot.revision, pod.revision);
    assert.equal(snapshot.activationGeneration, pod.generation);
    return snapshot;
  };
  const stop = async (pod) => {
    if (pod.exited()) return;
    const final = await pod.command('stop'),
      exit = await timeout(pod.completed, 15000);
    assertRoutingRolloutSnapshot(final, pod.expected);
    assert.equal(exit.exitCode, 0);
    assert.equal(final.state, 'CLOSED');
    assert.equal(final.listening, false);
    assert.equal(final.closeEvents, 1);
    assert.equal(final.physicalSockets + final.activeHandlers + final.logViolations, 0);
    assert.equal(final.providerLoads, 1);
    assert.equal(final.resource.gcDelivery.observerDisconnected, true);
    const successful = final.events.filter((event) => event.status === 'ok');
    const expected = Object.values(final.calls)
      .flat()
      .reduce((sum, value) => sum + value, 0);
    assert.equal(successful.length, expected);
    assert.ok(
      final.events.every(
        (event) =>
          event.revision === pod.revision &&
          event.activationGeneration === pod.generation &&
          event.complete,
      ),
    );
    finalPods.push({ slot: pod.slot, ...final, exit, stderrBytes: pod.stderrBytes() });
    await save('pod-' + pod.slot + '-stopped.json', {
      pod: finalPods.at(-1),
      timed: true,
      status: 'UNVERIFIED',
    });
  };
  const milestone = async (name) => {
    milestones.push(name);
    await save('milestone-' + milestones.length + '.json', {
      status: 'UNVERIFIED',
      stage: name,
      requests: requests.length,
      pods: pods.map((pod) => ({
        slot: pod.slot,
        pid: pod.child.pid,
        revision: pod.revision,
        generation: pod.generation,
        exited: pod.exited(),
      })),
    });
  };
  try {
    raw = await open(journalPath, 'wx', 0o600);
    await activate(1);
    stage = 'old-pods';
    const oldA = await start(0, 1),
      oldB = await start(1, 1);
    await checkPod(oldA);
    await checkPod(oldB);
    const before = await oldA.command('snapshot');
    for (const token of [fixture.invalidToken, fixture.unscopedToken]) {
      const response = await call(oldA, 0, 'denied', { token });
      assert.equal(response.status, token === fixture.invalidToken ? 401 : 403);
    }
    for (const controls of [{ wrongName: true }, { untrusted: true }])
      await assert.rejects(
        exchange(oldA.origin, fixture, rolloutActionPath, { body: { amount: 7 }, ...controls }),
        (error) =>
          controls.wrongName
            ? error.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
            : [
                'DEPTH_ZERO_SELF_SIGNED_CERT',
                'SELF_SIGNED_CERT_IN_CHAIN',
                'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
              ].includes(error.code),
      );
    assert.deepEqual((await oldA.command('snapshot')).calls, before.calls);
    await milestone('r1-stable');
    stage = 'mixed-r1-r2';
    await activate(2);
    const stale = await oldA.command('snapshot');
    assert.throws(() => assertRoutingRolloutSnapshot(stale, facts[1]), { code: 'ERR_ASSERTION' });
    await milestone('stale-pod-rejected-against-operator-r2');
    const nextA = await start(2, 2);
    await checkPod(oldA);
    await checkPod(oldB);
    await checkPod(nextA);
    await milestone('mixed-r1-r2');
    stage = 'old-pod-physical-drain';
    let heldSettled = false;
    const held = call(oldA, 0, 'hold').finally(() => {
      heldSettled = true;
    });
    void held.catch(() => undefined);
    await oldA.held();
    const draining = await oldA.command('drain');
    assert.equal(draining.state, 'DRAINING');
    assert.equal(draining.activeHandlers, 1);
    await Promise.all(
      Array.from({ length: 8 }, (_value, index) => dispatch(index % 2 ? oldB : nextA, index % 3)),
    );
    assert.equal(heldSettled, false);
    await oldA.command('release');
    const heldResponse = await held;
    assert.equal(heldResponse.status, 200);
    assert.deepEqual(heldResponse.body, { version: 1, ownerSlot: 0, total: 14 });
    await stop(oldA);
    await assert.rejects(
      exchange(oldA.origin, fixture, rolloutActionPath, { body: { amount: 7 } }),
      { code: 'ECONNREFUSED' },
    );
    await dispatch(nextA, 1);
    await milestone('old-pod-drained-new-healthy');
    stage = 'ordinary-restart';
    await stop(oldB);
    const nextB = await start(3, 2);
    await checkPod(nextB);
    await checkPod(nextA);
    await milestone('r2-restart-complete');
    stage = 'mixed-r2-r3-disabled';
    await activate(3);
    await stop(nextB);
    const disabled = await start(4, 3);
    await checkPod(nextA);
    const untouched = await disabled.command('snapshot');
    await checkPod(disabled);
    const after = await disabled.command('snapshot');
    assert.equal(after.calls.v1[1] + after.calls.v2[1] + after.calls.hold[1], 0);
    assert.equal(untouched.calls.v1[1], 0);
    await milestone('mixed-r2-r3-no-fallback');
    await stop(nextA);
    await Promise.all([dispatch(disabled, 0), dispatch(disabled, 2)]);
    await stop(disabled);
    await milestone('all-physical-owners-retired');
    assert.equal(new Set(pods.map((pod) => pod.child.pid)).size, 5);
    assert.equal(finalPods.length, 5);
    stage = 'complete';
  } catch (error) {
    failure = { stage, code: safeCode(error) };
  } finally {
    for (const pod of pods)
      if (!pod.exited()) {
        try {
          await stop(pod);
        } catch (error) {
          cleanupFailures.push({ slot: pod.slot, code: safeCode(error) });
          pod.child.kill('SIGTERM');
          try {
            await timeout(pod.completed, 15000);
          } catch {
            pod.child.kill('SIGKILL');
            await timeout(pod.completed, 5000);
          }
        }
      }
    await journalTail;
    await raw?.close();
  }
  const result = {
    ...metadata,
    timed: requests.length > 0,
    status: failure || cleanupFailures.length ? 'PARTIAL_UNVERIFIED' : 'FUNCTIONAL_PROBE',
    verified: !failure && !cleanupFailures.length,
    releaseGate: false,
    stage,
    failure: failure ?? null,
    cleanupFailures,
    milestones,
    requests: requests.length,
    registryFacts: facts,
    pods: finalPods,
    distinctChildPids: new Set(pods.map((pod) => pod.child.pid)).size,
    allChildrenRetired: pods.every((pod) => pod.exited()),
    raw: { file: 'requests.jsonl', rows: requests.length, bytes: rawBytes },
    maximumSimultaneousPods: 3,
    controls: {
      invalidSignatureAndMissingScopeBeforeEffects: milestones.includes('r1-stable'),
      untrustedCaAndWrongNameBeforeEffects: milestones.includes('r1-stable'),
      concurrentTrafficDuringHeldDrain: milestones.includes('old-pod-drained-new-healthy'),
      retiredListenerConnectionRefused: milestones.includes('old-pod-drained-new-healthy'),
      disabledBindingWithoutOtherTenantFallback: milestones.includes('mixed-r2-r3-no-fallback'),
      staleSnapshotRejectedAgainstOperatorR2: milestones.includes(
        'stale-pod-rejected-against-operator-r2',
      ),
    },
  };
  await save('case-observations.json', result);
  return result;
}

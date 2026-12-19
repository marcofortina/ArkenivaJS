// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { types } from 'node:util';
import {
  constants,
  openSync,
  closeSync,
  fstatSync,
  lstatSync,
  realpathSync,
  writeFileSync,
} from 'node:fs';
import { isAbsolute, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const stages = new Set([
    'input-validation',
    'service-startup',
    'verification',
    'source-provenance',
    'measurement',
    'resource-finalization',
    'result-completion',
    'telemetry-flush',
    'telemetry-quality',
    'application-stop',
    'framework-dispose',
    'native-close',
    'sink-close',
    'response-delivery',
  ]),
  kinds = new Set(['rejection', 'uncaught-exception', 'nonzero-exit']);

/** Retain only fixed failure categories through a held private directory descriptor. */
export function createPureWorkerFailureCheckpoint() {
  let directoryFd,
    stage = 'input-validation',
    primary,
    telemetryQuality,
    closed = false;
  return {
    selectDirectory(directory) {
      assert.equal(closed, false);
      if (process.platform !== 'linux') return;
      assert.equal(directoryFd, undefined);
      assert.equal(typeof directory, 'string');
      assert.ok(isAbsolute(directory) && resolve(directory) === directory);
      const root = realpathSync(fileURLToPath(new URL('../../', import.meta.url)));
      assert.ok(directory !== root && !directory.startsWith(root + sep));
      assert.equal(realpathSync(directory), directory);
      let held;
      try {
        held = openSync(
          directory,
          constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
        );
        const before = lstatSync(directory);
        assert.ok(before.isDirectory() && !before.isSymbolicLink());
        assert.equal(before.uid, process.getuid());
        assert.equal(before.mode & 0o077, 0);
        const after = fstatSync(held);
        assert.ok(after.isDirectory());
        for (const key of ['dev', 'ino', 'uid', 'mode']) assert.equal(after[key], before[key]);
        directoryFd = held;
        held = undefined;
      } finally {
        if (held !== undefined) closeSync(held);
      }
    },
    enter(value) {
      assert.ok(stages.has(value));
      stage = value;
    },
    reject() {
      primary ??= stage;
    },
    observeTelemetryQuality(value) {
      if (closed || telemetryQuality || !value || typeof value !== 'object' || types.isProxy(value))
        return false;
      const captured = {};
      for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures']) {
        const field = Object.getOwnPropertyDescriptor(value, key);
        if (!field || !('value' in field) || !Number.isSafeInteger(field.value) || field.value < 0)
          return false;
        captured[key] = field.value;
      }
      telemetryQuality = Object.freeze(captured);
      return true;
    },
    persist(kind) {
      assert.ok(kinds.has(kind));
      if (directoryFd === undefined || closed) return false;
      const body =
        JSON.stringify({
          failureStage: primary ?? stage,
          failureKind: kind,
          validation: 'UNVERIFIED',
          releaseGate: false,
          ...(telemetryQuality ? { telemetryQuality } : {}),
        }) + '\n';
      assert.ok(Buffer.byteLength(body) <= 512);
      let output;
      try {
        output = openSync(
          '/proc/self/fd/' + directoryFd + '/worker-failure-observation.json',
          constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
          0o600,
        );
        writeFileSync(output, body);
        return true;
      } catch {
        return false;
      } finally {
        if (output !== undefined) {
          try {
            closeSync(output);
          } catch {
            /* Keep diagnostic cleanup from replacing the workload failure. */
          }
        }
      }
    },
    close() {
      if (closed) return;
      closed = true;
      if (directoryFd !== undefined) {
        try {
          closeSync(directoryFd);
        } catch {
          // The process exit remains authoritative if this diagnostic descriptor is already closed.
        } finally {
          directoryFd = undefined;
        }
      }
    },
  };
}

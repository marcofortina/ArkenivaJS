// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { COMPONENTS } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { uploadPlugin, UPLOAD_CAPABILITY } from '@arkenivajs/upload';
import {
  nativeUpload,
  uploadPolicy,
  uploadProbePolicy,
  uploadSettings,
  verifyUpload,
  uploadObservation,
  prepareUpload,
  uploadWorkload,
  completeUpload,
} from './upload-workload.mjs';

const UPLOAD_COMPARISON = Symbol('upload-comparison');

export function createUploadAdapter({
  iterations = 100,
  warmupIterations = 20,
  largeFileProbe = false,
} = {}) {
  assert.ok(Number.isSafeInteger(iterations) && iterations >= 10 && iterations <= 100);
  assert.ok(
    Number.isSafeInteger(warmupIterations) && warmupIterations >= 0 && warmupIterations <= 20,
  );
  assert.equal(typeof largeFileProbe, 'boolean');
  const policyFor = (fixture) =>
    largeFileProbe ? uploadProbePolicy(fixture.fileBytes) : uploadPolicy;
  return {
    name: largeFileProbe ? 'upload-large' : 'upload',
    asynchronous: true,
    native(fixture) {
      return nativeUpload({
        policy: policyFor(fixture),
        ...(largeFileProbe ? { requestTimeoutMs: 60000 } : {}),
      });
    },
    framework(fixture, mode) {
      const observation = uploadObservation();
      return {
        plugin: {
          id: 'upload-comparison-probe',
          version: '0.1.0',
          capabilities: new Set(),
          dependencies: ['api', 'upload'],
          init(context) {
            const api = context.require(COMPONENTS.api),
              upload = context.require(UPLOAD_CAPABILITY);
            context.provide(UPLOAD_COMPARISON, {
              address: () => api.address(),
              stats: () => api.stats(),
              uploadStats: () => upload.stats(),
              observation,
            });
          },
          close() {},
        },
        plugins: [
          apiPlugin({ dependencies: mode === 'FRAMEWORK' ? [] : ['telemetry'] }),
          uploadPlugin(uploadSettings(observation, policyFor(fixture))),
        ],
        http: { host: '127.0.0.1', port: 0, requestTimeoutMs: largeFileProbe ? 60000 : 5000 },
        telemetryOptions: { labelValues: { route: ['/uploads'] } },
        key: UPLOAD_COMPARISON,
      };
    },
    async verify(service, fixture) {
      const result = await verifyUpload(service, fixture);
      if (fixture.sampleMultipart)
        prepareUpload(service, fixture, {
          iterations,
          warmupIterations,
          ...(largeFileProbe
            ? {
                fileBytes: fixture.fileBytes,
                policy: policyFor(fixture),
                requestTimeoutMs: 60000,
              }
            : {}),
        });
      return result;
    },
    iterations,
    warmupIterations,
    retainRawSamples: true,
    workload: uploadWorkload,
    complete: completeUpload,
    close: (service) => service.close(),
  };
}

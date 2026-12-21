// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import type { Writable } from 'node:stream';
import { createApplication } from '@arkenivajs/core';
import { apiPlugin, type ManagedApiServer } from '@arkenivajs/api';
import { dataCsvPlugin } from '@arkenivajs/data-csv';
import { loggingPlugin } from '@arkenivajs/logging';
import { securityPlugin } from '@arkenivajs/security';
import { healthPlugin } from '@arkenivajs/health';
import { telemetryPlugin } from '@arkenivajs/telemetry';
import { meteringPlugin } from '@arkenivajs/metering';
import helmet from '@fastify/helmet';
import { registerReports, recentMfa, type ReportBackend } from './reports.js';

export const audience = 'api://enterprise-reports';

/** Disposable bearer-only resource server. No login, cookies or issuer supplied by a request. */
export async function createReportApplication(
  issuer: string,
  workspace: string,
  destination: Writable,
  backend: ReportBackend,
) {
  const app = await createApplication({
    service: { name: 'report-api', version: '0.1.0', environment: 'test' },
    http: { host: '127.0.0.1', port: 0, requestTimeoutMs: 5000 },
    security: {
      issuer,
      audience,
      algorithms: ['ES256'],
      assuranceResolver: (identity) => (recentMfa(issuer, identity) ? 'mfa' : 'single-factor'),
    },
    telemetry: { mode: 'off' },
    metering: { enabled: true, exporter: 'jsonl', path: 'events.jsonl' },
    plugins: [
      loggingPlugin({ destination }),
      securityPlugin({ allowInsecureLoopback: true }),
      telemetryPlugin(),
      meteringPlugin({
        workspace,
        dependencies: ['telemetry'],
        usageDefinitions: { 'reports.csv.bytes': 'bytes', 'reports.accepted': 'operations' },
      }),
      dataCsvPlugin({
        defaults: {
          hasHeader: true,
          maxRows: 2,
          maxColumns: 2,
          maxRecordBytes: 8192,
          escapeSpreadsheetFormulas: true,
        },
        policy: { maxConcurrent: 4, timeoutMs: 2000, maxInputBytes: 16384, maxOutputBytes: 16384 },
      }),
      healthPlugin(),
      apiPlugin({ dependencies: ['security', 'metering', 'telemetry'], bodyLimitBytes: 1024 }),
    ],
  });
  const api = app.api as ManagedApiServer;
  try {
    api.native().register(helmet, {
      contentSecurityPolicy: {
        directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] },
        useDefaults: false,
      },
    });
    api.native().addHook('onSend', async (_request, reply, payload) => {
      reply.header('Cache-Control', 'private, no-store');
      return payload;
    });
    registerReports(app, backend);
    return app;
  } catch (error) {
    await app.stop();
    throw error;
  }
}

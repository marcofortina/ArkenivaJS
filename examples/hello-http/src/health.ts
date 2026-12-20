// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { createApplication, type HttpServerOptions } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { loggingPlugin } from '@arkenivajs/logging';

/** Register the same public loopback route for plain HTTP and direct HTTPS. */
export async function createHealthApplication(
  http: HttpServerOptions,
  environment: 'development' | 'test' = 'development',
) {
  const app = await createApplication({
    service: { name: 'hello-health', version: '1.0.0', environment },
    http,
    plugins: [loggingPlugin(), apiPlugin()],
  });
  app.api.get('/health', {
    schema: {
      response: {
        type: 'object',
        properties: { ok: { type: 'boolean' } },
        required: ['ok'],
        additionalProperties: false,
      },
    },
    auth: { required: false },
    handler: () => ({ ok: true }),
  });
  return app;
}

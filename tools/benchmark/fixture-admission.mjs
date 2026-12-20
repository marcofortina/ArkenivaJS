// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import rateLimit from '@fastify/rate-limit';

// One counter per disposable listener. Forwarded headers, bearer contents and socket
// churn must not create new buckets. Leave headroom for setup and concurrent offers.
const limits = Object.freeze({ routing: 128, subscription: 256, http2: 128, sustained: 12000 });

export function fixtureLimit(workload) {
  if (!Object.hasOwn(limits, workload)) throw new Error('Unknown fixture admission policy');
  return {
    global: false,
    max: limits[workload],
    timeWindow: 1000,
    keyGenerator: () => 'listener',
    skipOnError: false,
  };
}

/** Run the plugin's counter before authentication, including on WebSocket upgrades.
 * Send rejections directly so route error translators cannot change the status.
 */
export function guardFixture(server) {
  const consume = server.createRateLimit();
  server.addHook('onRequest', async (request, reply) => {
    const result = await consume(request);
    if (result.isExceeded)
      return reply
        .header('retry-after', String(result.ttlInSeconds))
        .header('cache-control', 'no-store')
        .code(429)
        .send({ error: 'EK_HTTP_RATE_LIMIT' });
  });
}

/** Apply the identical admission policy to the framework's existing Fastify listener. */
export function fixtureAdmission(api, workload) {
  return {
    id: 'benchmark-admission',
    version: '1.0.0',
    capabilities: new Set(),
    dependencies: ['api'],
    async init(context) {
      const server = context.require(api).native();
      await server.register(rateLimit, fixtureLimit(workload));
      guardFixture(server);
    },
    close() {},
  };
}

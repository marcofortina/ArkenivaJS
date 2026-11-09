// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { request } from 'node:http';

process.once('message', async ({ mode, fixture, endpoint }) => {
  // Announce clean early statistics before a final export, as SDK shutdown may do.
  await new Promise((resolve) =>
    process.send(
      {
        ok: true,
        result: {
          mode,
          records: [],
          verification: { syntheticCollectorGuard: true },
          resource: null,
          quality: { droppedSpans: 0, droppedMetrics: 0, exportFailures: 0 },
        },
      },
      resolve,
    ),
  );
  const body = JSON.stringify(fixture.leak ? { value: fixture.value } : { resourceMetrics: [] });
  await new Promise((resolve, reject) => {
    const client = request(
      new URL('/v1/metrics', endpoint),
      { method: 'POST', headers: { 'content-type': 'application/json' } },
      (response) => {
        response.resume();
        response.once('end', resolve);
      },
    );
    client.once('error', reject);
    client.end(body);
  });
  process.disconnect();
});

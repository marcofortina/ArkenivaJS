// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { pathToFileURL } from 'node:url';
import { exercise, post } from './fixture.js';
import type { Report, ReportBackend } from './reports.js';

/** Test-only repository and outbox. Access is specific to both the subject and the tenant. */
export function memoryBackend() {
  const rows: Report[] = [
    { tenant: 'north', id: 'monthly', revision: '1', description: 'North, January' },
    { tenant: 'south', id: 'monthly', revision: '1', description: '=private-south' },
    { tenant: 'south', id: 'annual', revision: '1', description: 'South annual' },
  ];
  const outbox = new Map<string, Buffer[]>();
  const backend: ReportBackend = {
    async read({ tenantId, identity }, id) {
      return identity.subject === 'analyst'
        ? (rows.find((row) => row.tenant === tenantId && row.id === id) ?? null)
        : null;
    },
    async authorize({ tenantId, identity }, snapshot) {
      return (
        identity.subject === 'analyst' &&
        rows.some(
          (row) =>
            row.tenant === tenantId && row.id === snapshot.id && row.revision === snapshot.revision,
        )
      );
    },
    async dispatch({ tenantId }, attachment) {
      const key = Buffer.from(tenantId).toString('hex') + '-';
      if (!attachment.name.startsWith(key)) throw new Error('Destination mismatch');
      const queue = outbox.get(attachment.name) ?? [];
      queue.push(attachment.bytes);
      outbox.set(attachment.name, queue);
    },
  };
  return { backend, outbox };
}

/** Run two simultaneous tenant requests without printing tokens, report data or individual usage. */
export async function runExample() {
  const { backend, outbox } = memoryBackend();
  const { result, events } = await exercise(backend, async ({ origin, token }) => {
    const statuses = await Promise.all(
      ['north', 'south'].map(async (tenant) => (await post(origin, await token(tenant))).status),
    );
    return statuses;
  });
  if (result.some((status) => status !== 200) || outbox.size !== 2 || events.length !== 2)
    throw new Error('The report run did not complete');
  return { accepted: outbox.size, events: events.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    console.log(JSON.stringify(await runExample()));
  } catch {
    console.error('The disposable report example failed');
    process.exitCode = 1;
  }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createGraphqlRawWriter } from '../../graphql-sustained-policy.mjs';

assert.match(
  await readFile('/proc/self/limits', 'utf8'),
  /^Max core file size\s+0\s+0\s+bytes\s*$/m,
);
assert.ok(process.execArgv.includes('--max-old-space-size=32'));

// Synthetic records exercise capture memory, not application latency or throughput.
const path = join(process.argv[2], 'latency.jsonl'),
  count = 200000,
  expected = createHash('sha256'),
  writer = await createGraphqlRawWriter(path);
for (let index = 0; index < count; index++) {
  const record = { index, tenantIndex: index % 2, elapsedMs: (index % 1000) / 1000, error: null };
  expected.update(JSON.stringify(record) + '\n');
  writer.append(record);
}
const actual = await writer.close(),
  digest = createHash('sha256');
let bytes = 0,
  rows = 0;
for await (const chunk of createReadStream(path)) {
  bytes += chunk.length;
  digest.update(chunk);
  for (const byte of chunk) if (byte === 10) rows++;
}
assert.equal(actual.count, count);
assert.equal(rows, count);
assert.equal(actual.bytes, bytes);
assert.equal(actual.sha256, expected.digest('hex'));
assert.equal(actual.sha256, digest.digest('hex'));
process.stdout.write(
  JSON.stringify({ synthetic: true, rows, bytes, sha256: actual.sha256 }) + '\n',
);

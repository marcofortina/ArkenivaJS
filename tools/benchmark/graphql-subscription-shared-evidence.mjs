// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { lstat, open, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import {
  sharedMetadata,
  sharedProfiles,
  sharedPrivacyScanner,
} from './graphql-subscription-shared-policy.mjs';

/** Capture only quiescent owned regular observations, including empty stock OTLP and usage rotations. */
export async function captureSharedArtifacts(directory, metadata, privateValues) {
  const members = [];
  let totalBytes = 0;
  const walk = async (parent, relative = '', depth = 0) => {
    assert.ok(depth <= 4);
    const info = await lstat(parent, { bigint: true });
    assert.ok(
      info.isDirectory() &&
        (info.mode & 0o077n) === 0n &&
        (!process.getuid || info.uid === BigInt(process.getuid())),
    );
    for (const name of (await readdir(parent)).sort()) {
      assert.match(name, /^[A-Za-z0-9][A-Za-z0-9.-]{0,95}$/);
      assert.equal(
        name.endsWith('.metadata.json'),
        false,
        'Artifact sidecars must not exist before final capture',
      );
      const path = join(parent, name),
        artifact = relative + name,
        file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK),
        hash = createHash('sha256');
      let bytes = 0,
        json = '';
      const privacy = sharedPrivacyScanner(privateValues);
      try {
        const initial = await lstat(path, { bigint: true });
        const same = (info) =>
          ['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'nlink', 'mtimeNs', 'ctimeNs'].every(
            (key) => info[key] === initial[key],
          );
        assert.ok(same(await file.stat({ bigint: true })));
        if (initial.isDirectory()) {
          await walk(path, artifact + '/', depth + 1);
          const after = await lstat(path, { bigint: true });
          assert.ok(after.isDirectory() && after.dev === initial.dev && after.ino === initial.ino);
          continue;
        }
        assert.ok(
          initial.isFile() &&
            initial.nlink === 1n &&
            (initial.mode & 0o077n) === 0n &&
            (!process.getuid || initial.uid === BigInt(process.getuid())) &&
            initial.size <= 33554432n,
        );
        assert.ok(members.length < 256);
        for await (const chunk of file.createReadStream({
          autoClose: false,
          highWaterMark: 16384,
        })) {
          bytes += chunk.length;
          totalBytes += chunk.length;
          assert.ok(bytes <= 33554432 && totalBytes <= 67108864);
          hash.update(chunk);
          const text = privacy.write(chunk);
          if (name.endsWith('.json')) {
            assert.ok(bytes <= 1048576);
            json += text;
          }
        }
        const final = privacy.finish();
        if (name.endsWith('.json')) json += final;
        assert.equal(BigInt(bytes), initial.size);
        assert.ok(
          same(await file.stat({ bigint: true })) && same(await lstat(path, { bigint: true })),
        );
      } finally {
        await file.close();
      }
      const member = { file: artifact, bytes, sha256: hash.digest('hex') };
      const timed =
        name === 'delivery.jsonl'
          ? bytes > 0
          : name.endsWith('.json')
            ? JSON.parse(json).timed === true
            : false;
      members.push(member);
      await writeFile(
        path + '.metadata.json',
        JSON.stringify(
          sharedMetadata(
            {
              ...metadata,
              mode: sharedProfiles.includes(artifact.split('/')[0])
                ? artifact.split('/')[0]
                : metadata.mode,
            },
            {
              artifact: member,
              status: 'UNVERIFIED',
              sampleCount: null,
              sampleUnit:
                'Not attributed: raw stock bodies/usage records and control snapshots retain their own counts',
              timed,
            },
          ),
          null,
          2,
        ) + '\n',
        { flag: 'wx', mode: 0o600 },
      );
    }
  };
  await walk(directory);
  return { members, totalBytes };
}

/** Final eligibility is written only after artifact privacy, physical cleanup and source checks. */
export async function saveSharedReport(directory, metadata, observations, privateValues) {
  const report = sharedMetadata(metadata, observations),
    encoded = JSON.stringify(report, null, 2) + '\n';
  assert.ok(Buffer.byteLength(encoded) <= 1048576);
  for (const value of privateValues)
    assert.equal(
      encoded.includes(value),
      false,
      'Private shared fixture input reached final observations',
    );
  const file = 'report.json',
    bytes = Buffer.from(encoded),
    artifact = {
      file,
      bytes: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'),
    };
  await writeFile(join(directory, file), bytes, { flag: 'wx', mode: 0o600 });
  await writeFile(
    join(directory, file + '.metadata.json'),
    JSON.stringify(
      sharedMetadata(metadata, {
        status: report.status,
        sampleCount: report.sampleCount,
        timed: report.timed,
        artifact,
      }),
      null,
      2,
    ) + '\n',
    { flag: 'wx', mode: 0o600 },
  );
  return report;
}

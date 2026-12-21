// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import type { TestContext } from 'node:test';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import { promisify } from 'node:util';
import { createApplication } from '@arkenivajs/core';
import { MAIL_CAPABILITY, mailPlugin, type MailService } from '@arkenivajs/mail';
import { SMTPServer } from 'smtp-server';
import { simpleParser } from 'mailparser';
import { mailDispatch } from '../src/dispatch.js';

/** Test file processes are isolated. Trust the ephemeral loopback certificate only during this test. */
export async function relay(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'arkeniva-report-smtp-'));
  const keyFile = join(directory, 'server.key'),
    certFile = join(directory, 'server.pem');
  const previous = getCACertificates('default');
  const credentials = new Map([
    ['user', randomBytes(12).toString('hex')],
    ['password', randomBytes(32).toString('hex')],
  ]);
  const messages: Buffer[] = [];
  // The cleanup hook also owns partially initialized resources on setup failure.
  const owned: {
    server?: SMTPServer;
    key?: Buffer;
    transport?: Awaited<ReturnType<typeof createApplication>>;
  } = {};
  t.after(async () => {
    try {
      await owned.transport?.stop();
    } finally {
      try {
        const server = owned.server;
        if (server?.server.listening) await new Promise<void>((resolve) => server.close(resolve));
      } finally {
        setDefaultCACertificates(previous);
        credentials.clear();
        owned.key?.fill(0);
        await rm(directory, { force: true, recursive: true });
      }
    }
  });
  await promisify(execFile)(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=DNS:localhost',
      '-keyout',
      keyFile,
      '-out',
      certFile,
    ],
    { timeout: 10000 },
  );
  const key = await readFile(keyFile);
  owned.key = key;
  const cert = await readFile(certFile, 'utf8');
  setDefaultCACertificates([...previous, cert]);
  const server = new SMTPServer({
    cert,
    key,
    logger: false,
    secure: false,
    closeTimeout: 100,
    disableReverseLookup: true,
    size: 65536,
    onAuth(auth, session, done) {
      if (
        !session.secure ||
        auth.username !== credentials.get('user') ||
        auth.password !== credentials.get('password')
      )
        return done(new Error('Report relay authentication denied'));
      done(null, { user: 'report-api' });
    },
    onData(stream, session, done) {
      const parts: Buffer[] = [];
      let length = 0;
      stream.on('data', (part: Buffer) => {
        length += part.length;
        if (length <= 65536) parts.push(part);
      });
      stream.once('error', done);
      stream.once('end', () => {
        if (!session.secure || stream.sizeExceeded || length > 65536)
          return done(new Error('Report submission rejected'));
        messages.push(Buffer.concat(parts));
        done(null, 'Report accepted');
      });
    },
  });
  owned.server = server;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.server.address();
  if (!address || typeof address === 'string') throw new Error('Report relay did not bind');
  const transport = await createApplication({
    service: { name: 'report-relay', version: '0.1.0', environment: 'test' },
    plugins: [
      mailPlugin({
        transports: [
          {
            name: 'relay',
            host: 'localhost',
            port: address.port,
            requireTls: true,
            usernameRef: 'user',
            passwordRef: 'password',
            allowedFromAddresses: ['reports@example.test'],
            maxAttachmentBytes: 16384,
          },
        ],
        secretProvider: {
          async get(reference) {
            const value = credentials.get(reference);
            if (!value) throw new Error('Missing relay credential');
            return { bytes: Buffer.from(value), keyVersion: 'ephemeral' };
          },
        },
        policy: { timeoutMs: 5000, maxConcurrent: 4, maxInputBytes: 65536, maxOutputBytes: 65536 },
      }),
    ],
  });
  owned.transport = transport;
  await transport.start();
  return {
    dispatch: mailDispatch(transport.resolve<MailService>(MAIL_CAPABILITY)),
    received: () =>
      Promise.all(
        messages.map(async (raw) => {
          const message = await simpleParser(raw);
          if (message.attachments.length !== 1 || !message.to || Array.isArray(message.to))
            throw new Error('Malformed report envelope');
          return {
            to: message.to.value.map((v) => v.address),
            filename: message.attachments[0]!.filename,
            content: message.attachments[0]!.content.toString(),
            mime: message.attachments[0]!.contentType,
          };
        }),
      ),
  };
}

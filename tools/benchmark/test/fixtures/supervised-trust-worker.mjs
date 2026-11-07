// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { setInterval } from 'node:timers';
import { get } from 'node:https';
import { open } from 'node:fs/promises';

process.once('message', async (input) => {
  if (input.hang) {
    setInterval(() => {}, 1000);
    return;
  }
  let immutableCapture = false;
  if (process.env.NODE_EXTRA_CA_CERTS) {
    const handle = await open(process.env.NODE_EXTRA_CA_CERTS, 'r+');
    try {
      await handle.write(Buffer.from('tamper'), 0, 6, 0);
    } catch (error) {
      immutableCapture = error.code === 'EPERM';
    } finally {
      await handle.close();
    }
  }
  const req = get(input.url, { timeout: 2000 }, (response) => {
    const authorized = response.socket.authorized === true;
    response.resume();
    response.once('end', () =>
      process.send(
        {
          authorized,
          status: response.statusCode,
          immutableCapture,
          trustProvided: typeof process.env.NODE_EXTRA_CA_CERTS === 'string',
          inheritedPrivateEnvironment: process.env.ARKENIVA_PRIVATE_SUPERVISOR_TEST !== undefined,
          nodeOptionsInherited: process.env.NODE_OPTIONS !== undefined,
        },
        () => process.disconnect(),
      ),
    );
  });
  req.once('error', () => process.send({ rejected: true }, () => process.disconnect()));
  req.once('timeout', () => req.destroy());
});

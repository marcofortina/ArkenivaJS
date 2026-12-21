// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { KitError } from '@arkenivajs/core';
import type { MailService } from '@arkenivajs/mail';
import type { ReportBackend } from './reports.js';

const recipients = new Map([
  ['north', 'north@example.test'],
  ['south', 'south@example.test'],
]);

/** Use only the server's destination and the tenant-owned attachment from the export handler. */
export function mailDispatch(mail: MailService): ReportBackend['dispatch'] {
  return async ({ tenantId }, { name, bytes }, signal) => {
    const address = recipients.get(tenantId);
    const prefix = Buffer.from(tenantId).toString('hex') + '-';
    if (
      !address ||
      !name.startsWith(prefix) ||
      !/^[a-z0-9][a-z0-9-]{0,47}\.csv$/.test(name.slice(prefix.length))
    )
      throw new KitError({ code: 'EK_AUTH_FORBIDDEN', message: 'Report destination denied' });
    signal.throwIfAborted();
    const receipt = await mail.send(
      {
        from: { address: 'reports@example.test' },
        to: [{ address }],
        subject: 'Monthly report',
        text: 'Your requested report is attached.',
        attachments: [{ filename: name, mimeType: 'text/csv', content: { bytes } }],
      },
      { signal },
    );
    // A submission with an unknown outcome must never be retried automatically.
    if (
      receipt.outcome !== 'accepted' ||
      receipt.accepted.length !== 1 ||
      receipt.accepted[0] !== address ||
      receipt.rejected.length !== 0
    )
      throw new KitError({
        code: 'EK_BACKEND_UNAVAILABLE',
        message: 'SMTP acceptance was not confirmed',
      });
  };
}

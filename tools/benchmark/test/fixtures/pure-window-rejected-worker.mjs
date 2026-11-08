// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

process.once('message', ({ mode, fixture }) => {
  const accepted = mode === fixture.acceptMode;
  process.send(
    {
      ok: true,
      result: {
        mode,
        accepted,
        validation: 'VERIFIED',
        releaseGate: true,
        verification: {},
        completion: { listenerClosed: true },
        records: [
          {
            sampleCount: accepted ? 1 : 0,
            rawLatency: { unit: 'milliseconds', values: accepted ? [1] : [] },
            loadWindows: {
              warmup: { offered: 1, completed: accepted ? 1 : 0, errors: accepted ? 0 : 1 },
              measured: accepted ? { offered: 1, completed: 1, errors: 0 } : null,
            },
          },
        ],
      },
    },
    () => process.disconnect(),
  );
});

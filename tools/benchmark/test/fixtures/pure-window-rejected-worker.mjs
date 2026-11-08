// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

process.once('message', ({ mode }) => {
  process.send(
    {
      ok: true,
      result: {
        mode,
        accepted: false,
        validation: 'VERIFIED',
        releaseGate: true,
        verification: {},
        completion: { listenerClosed: true },
        records: [
          {
            sampleCount: 0,
            rawLatency: { unit: 'milliseconds', values: [] },
            loadWindows: { warmup: { offered: 1, completed: 0, errors: 1 }, measured: null },
          },
        ],
      },
    },
    () => process.disconnect(),
  );
});

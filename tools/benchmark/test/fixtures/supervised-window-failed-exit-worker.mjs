// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

process.once('message', () => {
  process.exitCode = 1;
  process.send({ ok: false }, () => process.disconnect());
});

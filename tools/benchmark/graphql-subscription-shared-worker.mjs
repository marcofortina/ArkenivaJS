// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runSharedSubscriptionScenario } from './graphql-subscription-shared-workload.mjs';

process.once('message', (input) => {
  void runSharedSubscriptionScenario(input).then(
    (result) =>
      process.send({ ok: result.verified, sampleCount: result.sampleCount }, () =>
        process.disconnect(),
      ),
    () => {
      process.exitCode = 1;
      process.send({ ok: false }, () => process.disconnect());
    },
  );
});

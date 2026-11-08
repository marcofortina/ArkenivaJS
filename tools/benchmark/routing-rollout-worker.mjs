// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runRoutingRolloutScenario } from './routing-rollout-workload.mjs';

process.once('message', (input) => {
  void runRoutingRolloutScenario(input).then(
    (result) =>
      process.send({ ok: result.verified, requests: result.requests, stage: result.stage }, () =>
        process.disconnect(),
      ),
    () => {
      process.exitCode = 1;
      process.send({ ok: false, stage: 'coordinator' }, () => process.disconnect());
    },
  );
});

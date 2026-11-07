// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { createUploadAdapter } from './upload-adapter.mjs';
import { runPureWorker } from './pure-worker.mjs';

runPureWorker(createUploadAdapter({ iterations: 10, warmupIterations: 0, largeFileProbe: true }));

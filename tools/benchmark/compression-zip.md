<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# ZIP stream comparison

Build the workspace and select a fresh absolute directory outside the repository:

```sh
pnpm --filter @arkenivajs/benchmark-foundation compression-zip --verify /private/zip-verification
```

The native reference uses streaming `fflate` Zip/ZipDeflate and buffer-backed
`yauzl`. The framework uses its public compression plugin with the existing
single-operation lane and five-second operation deadline. Both consume the same
two owned files. The parent prepares one fixed-timestamp input archive for all
four profiles. Functional checks fully consume both files and verify content
digests, byte counts, input ownership and stream retirement. Archive names and
contents stay outside telemetry and reports. The reference accepts only this
approved corpus; it is not a production archive-security adapter.

Run short sampling only in the owned disposable QEMU environment:

```sh
ARKENIVA_COMPRESSION_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation compression-zip --smoke /private/zip-smoke
```

Each isolated profile performs twenty warmup callbacks and one hundred retained
Tinybench samples for each operation. BASELINE uses the native reference;
FRAMEWORK uses the public facade with telemetry absent. STANDARD uses actual
metrics and trace sampling 0.1; DETAILED uses full sampling. Existing comparison
drivers keep their previous sampling settings. Completed callback counts must
match raw samples plus warmup before chronological observations receive phase
labels. An explicit observation bound fails instead of truncating data.

Observations include first input byte, first output byte, first extracted entry,
complete stream duration, exact compressed/uncompressed bytes, observed boundary
chunks, content digests and source retirement. Byte throughput uses actual bytes
and elapsed stream time. The first creation output can be a ZIP header. Creation
stream timing ends before bounded independent yauzl decoding and digest checks;
outer callback latency and CPU include that validation. Extraction timing
includes streaming digest updates. The native and public extractors buffer a
bounded compressed archive before their first entry because ZIP central-directory
access requires random access.

The native harness reports its observed callback queue maximum. Internal codec
and facade buffers remain unknown; boundary chunks are not a total buffer or
memory measurement. Worker resource windows cover setup after preflight, warmup,
sampling and diagnostic work as declared by the shared runner. Separate supervised
lifecycle observations include worker startup, preflight and closure. Parent
controller and Python observer resources are excluded. RSS is sampled, not an
exact allocation peak.

The report captures exact input and source hashes. A separate
`source-integrity.json` confirms those definitions remained unchanged through
execution. Check both artifacts and the command exit status. The current command
has no large ZIP pressure probe; its observations establish neither large-archive
backpressure nor calibrated overhead, five independent repetitions or a one-hour
soak. Reports remain `FUNCTIONAL_PROBE`, `measured:false` and `releaseGate:false`.
The existing GZIP/GUNZIP command retains its separate corpus and pressure probes.

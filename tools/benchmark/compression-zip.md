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
controller and Python observer resources are excluded from those fields. Sampling
adds a separate `coordinatorResource` per profile, covering the parent collector
and observation overhead from before worker launch through physical retirement
and supervised checkpointing. Its CPU seconds, sampled memory, event-loop and GC
summaries exclude children, the Python supervisor, cross-profile completion checks
and final report writing. Memory retains start/end/sampled peaks and sampling
quality; short peaks may be missed and unsampled delay is null. Keep the scopes
separate, without summing RSS or attributing lifecycle values to individual
operations or tenants. Nonmeasured `--verify` preserves its original report shape.
RSS is sampled, not an exact allocation peak.

The report captures exact input and source hashes. A separate
`source-integrity.json` confirms those definitions remained unchanged through
execution. Check both artifacts and the command exit status. Reports remain
`FUNCTIONAL_PROBE`, `measured:false` and `releaseGate:false`; a short sample does
not establish calibrated overhead, five repetitions or a one-hour soak.

## Separate 8 MiB pressure probes

After micro timing ends, each profile runs creation and extraction probes. A
shared deterministic 64 KiB fixture block is repeated lazily in 4096-byte pieces;
the plaintext is never collected. The existing default byte, expansion and
five-second operation limits remain unchanged. No archive or entry is written
to disk.

Creation consumes the real ZIP stream until at least 64 KiB of compressed output
has arrived. The consumer then holds while the actual input producer remains
unfinished. Several stable observations precede a hold of at least 50 ms; any
producer progress restarts settling. After resuming, all input bytes and the
source's finalization must reconcile. The bounded compressed archive is retained
in harness memory for independent streaming yauzl content validation. Its actual
size is reported explicitly. This validation buffer is additional harness work,
not a claim that ZIP creation itself requires whole-archive buffering.

The extraction probe prepares a separate fixed-timestamp native archive lazily.
Its bytes are identical across the four profiles. ZIP central-directory access
buffers the bounded compressed input before the first entry. A harness-owned
Readable observes the facade's output boundary and pauses the consumer before
all entry bytes have arrived. That output-boundary plateau cannot establish the
size or behavior of opaque upstream codec buffers. Both stream completeness and
the full plaintext digest must pass after resumption.

Known input/output Readable queues and resident validation/fixture archive bytes
are reported separately. These are boundary observations, not exact total memory
peaks. Probe byte throughput includes the consumer hold. Separate lifecycle CPU
and RSS include fixture encoding, validation, copies, probes, export and cleanup;
the micro timing resource window excludes the probes. Neither resource window
isolates standalone codec cost. Tiny healthy public operations after each probe
verify that the existing single-operation lane was released.

The existing GZIP/GUNZIP command retains its separate corpus and pressure probes.

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native XLSX workbook interoperability comparison

Timed smoke and checked windows retain a separate `coordinatorResource` for
every profile. This aggregate process window includes the loopback telemetry
collector and worker lifecycle coordination through physical retirement. It
excludes workers, native descendants, Python and external processes. Coordinator
CPU, 50 ms sampled RSS/heap, event-loop utilization/delay and GC must not be
assigned to individual workbook operations or tenants, combined with worker RSS,
or equated with the operation interval. Short memory peaks may be missed.
`--verify` retains its original nonmeasured shape without these observations.

`ARKENIVA_XLSX_SMOKE_TEST_DIRECTORY` may select a fresh private absolute external
directory to retain the actual read-smoke report and bounded observations.
Failed assertions still fail the test and cannot create verified results. This
does not change workbook contents, read counts, operation/profile deadlines or
the separate large-workbook correctness tests.

Build the workspace and select a fresh absolute report directory outside it:

```sh
pnpm --filter @arkenivajs/benchmark-foundation xlsx --verify /private/xlsx-verification
ARKENIVA_XLSX_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation xlsx --smoke /private/xlsx-smoke
```

Four isolated processes use native ExcelJS, the public workbook plugin, and
actual standard/detailed SDK profiles. In each, the selected adapter reads a
native workbook and the native adapter independently reads its output. Exact
sheet order, five rows across two sheets, leading-zero strings, Unicode,
booleans, interior nulls, Dates, number formats, bold text and font colors must
survive. A formula whose cached result deliberately differs from its calculated
value proves that formulas remain data. Formula-like text stays text.

Native input enters the selected adapter through one fresh single-pass source
with seven-byte compressed fragments. The target callback yields asynchronously;
successful write acknowledgement requires all callbacks to finish sequentially.
Receipts must match actual sheet/row and collected byte counts. Temporary input
staging is not enabled. Synthetic sheet names and cell contents must stay out of
reports and actual SDK exports.

The native baseline uses the ordinary bounded ExcelJS object model for this
small corpus. The framework uses bounded archive inspection, ordered worksheet
decoding and independently owned native children. This proves format
interoperability without claiming equivalent streaming cost, arbitrary workbook
fidelity or a complete hostile-input policy in the baseline.

`--verify` preserves this interoperability corpus without latency samples.
Unmarked `--smoke` rejects before worker or report creation. Explicit disposable
sampling first verifies interoperability, then reads one fixed 7,283-byte
compressed workbook: the same byte sequence and SHA-256 in every profile. Its
five rows across two worksheets were written by pinned ExcelJS 4.4.0; only ZIP
member timestamps were normalized using the standard ZIP library. Every member
body remains unchanged. The fixture is data, not a spreadsheet calculation engine.

The sole timed scenario performs exactly 20 warmup reads and 100 retained
Tinybench samples. Each callback creates one fresh single-pass source with
seven-byte compressed fragments, opens a reader, traverses both sheets in order,
validates every typed value and supported style, and awaits reader closure.
Formula caches remain deliberately uncalculated. Concurrent or excess callbacks
fail; up to 120 compact numeric results are retained within a ceiling of 128.
First-row latency starts before open and includes input/archive/metadata work.
Complete callback timing also includes validation and physical reader closure;
rows per second describes this small validated read, not bulk spreadsheet speed.
The input hash must remain unchanged after the whole corpus.

Linux supervision includes the profile worker and every native reader child,
startup, verification, warmup, sampling, export and cleanup. All owned children
must be waited, with no inaccessible or truncated observations. A trusted
90-second whole-profile controller budget allows the 120 fresh isolated reads;
the public 10-second per-operation policy, memory, concurrency, permissions and
isolation stay unchanged. Aggregate CPU and sampled summed RSS describe that
lifecycle. Shared pages may be counted repeatedly and brief peaks may be missed;
RSS is neither exact peak memory nor PSS. Opaque internal buffer sizes remain
unknown, and the independent native object model has different isolation costs.

Reports retain `releaseGate: false`. Write timing, large-file heap/peak-buffer and
backpressure acceptance, calibrated policy-equivalent budgets, five paired
repetitions and a one-hour soak remain separate work.

## Finite large-worksheet regression

An additional disposable functional case exercises 16,384 ordered rows and
98,304 cells through the public reader. Its native ExcelJS streaming fixture
collects only an explicitly bounded compressed archive in memory; no worksheet
row model or extracted files are retained. The input is supplied once in
4096-byte chunks. Every number, leading-zero string, boolean and Unicode value
must match, and an incremental digest reconciles the complete row sequence.

```sh
ARKENIVA_XLSX_LARGE_DISPOSABLE=1 node --test tools/benchmark/test/xlsx-large.integration.test.mjs
```

The application permits one workbook at a time, a ten-second operation deadline
and at most 8 MiB of compressed input/output. Default worksheet/cell/expansion
limits remain active. A harness-owned object-mode Readable, with a one-row high
water mark, observes only its output boundary. After 256 consumed rows it waits
for a stable unfinished producer and holds for at least 50 monotonic
milliseconds. Known queue length and row pulls are recorded. These observations
cannot establish the size or behavior of opaque child/parser/ZIP buffers.

The test verifies complete consumption and closes the reader. A separate
explicit abort after the first row is followed by an awaited reader close;
a healthy two-row read must then succeed on the same single workbook lane. Safe numeric diagnostics include the actual
archive size, first-row duration, plateau and row/cell totals. This finite case
makes no calibrated throughput, exact peak-memory, streaming compressed-input,
production-readiness or release-budget claim; its execution status must come
from the actual test result.

## Finite large-writer regression

The matching output case supplies 16,384 rows and 98,304 cells through one
async iterator to the public streaming writer. It checks one traversal,
complete iterator retirement and an exclusive workbook lane. Leading-zero
strings, Unicode, booleans, numbers and formula-like literal strings must
survive an independent ExcelJS read of every output cell and a complete
semantic digest.

```sh
ARKENIVA_XLSX_LARGE_WRITE_DISPOSABLE=1 node --test tools/benchmark/test/xlsx-large-write.integration.test.mjs
```

The target collects only the explicitly bounded compressed archive, at most
8 MiB. A pause of at least 50 monotonic milliseconds inside its first callback
must prevent another callback from starting. The successful receipt must
reconcile actual output bytes and all rows, with every callback completed.
The independent verifier uses the bounded native object model; no claim is
made about its streaming behavior or opaque native ZIP buffers.

A separate throwing target must return an explicit unknown output outcome,
without a success receipt or exposure of its private error text. After writer
close, a two-row workbook must succeed on the same single lane and pass
independent native verification. The ten-second operation deadline, default
row/cell/expansion limits and native isolation remain active. This is finite
functional evidence, without a calibrated throughput or peak-memory claim.

## Checked fixed-offer workbook reads

An explicitly disposable runner can select one complete fixed-workbook read
per offer. The existing two-sheet/five-row corpus, seven-byte source fragments,
style/date/formula checks and physical reader closure remain unchanged:

```sh
ARKENIVA_XLSX_BENCHMARK_DISPOSABLE=1 node tools/benchmark/xlsx.mjs \
  --sustained-smoke --operation readFiveRows --rate 1 --batch 1 \
  --output /private/xlsx-window
```

Batch size is exactly 1. The short functional mode uses 1 second of warmup and
2 seconds of steady offers; the example's rate of 1 is a functional test load,
not a certified capacity. The separately selected `--sustained-measure` mode
uses one 60/180-second trial. Drops or incomplete reads fail qualification.

Each returned observation must reconcile exact rows, sheets, input bytes,
one-shot source traversal and reader closure. Completion verifies the fixed
input fingerprint, splits bounded numeric first-row and reader-lifetime
observations by phase, and retires the owned input copy. Row payloads are not
accumulated between calls. Private lifecycle/phase checkpoints stay UNVERIFIED
pending independent review.

Hashing, exact cell checks and physical closure remain inside helper latency.
The native object-model baseline and the public isolated streaming reader
have different policy and buffering costs. Worker-window CPU/RSS and complete
supervised lifecycle resources have different scopes. These observations do
not establish write performance, large-workbook backpressure, formula
execution, opaque-buffer usage, exact peak memory, calibrated capacity or
wrapper overhead, repeated-run variance, soak or release acceptance. Original
read smoke and large read/write probes remain separate and unchanged.

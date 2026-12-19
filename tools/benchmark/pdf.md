<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native PDF interoperability and bounded inspection smoke

Timed smoke and checked windows also retain a separate `coordinatorResource`
for each profile. This aggregate includes the collector, orchestration and
observer overhead from before worker launch through physical worker retirement
and supervised lifecycle checkpointing. It excludes child processes, the
Python supervisor, external servers, comparison completion checks and final
report writing. Worker and process-tree resource fields retain their scopes.
Verification reports retain their original shape without coordinator fields.

Coordinator observations report CPU seconds, interval-sampled RSS/heap bytes,
event-loop utilization/delay and in-window GC. Resource boundaries freeze
before bounded GC delivery draining; absent delay samples remain null. Sampled
memory can miss brief peaks. Do not combine RSS scopes or interpret these
whole-profile windows as per-operation, per-tenant or worker-window costs.

Build the workspace and select a fresh absolute directory outside it:

```sh
pnpm --filter @arkenivajs/benchmark-foundation pdf --verify /private/pdf-verification
```

Four isolated comparison processes use pinned pdf-lib 1.17.1/PDF.js 6.4.299,
the public document plugin and actual standard/detailed SDK profiles. Each verifies
all five public operations against small synthetic searchable PDFs. Native engines
read public created/modified output, and the public service reads independently
created native input. Checks include private metadata, text geometry, rotated text
and exact three-page merge order. Helvetica and explicit coordinates avoid host font
discovery. Verification retains its original direct fork, `measured:false`, null
resource fields and no timing samples.

Real measurements require an explicitly owned disposable VM:

```sh
ARKENIVA_PDF_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation pdf --smoke /private/pdf-smoke
```

Smoke times only **inspection** of the identical fixed 1,301-byte unsigned inactive
one-page PDF. It uses all four supervised profiles, 20 excluded warmup callbacks and
100 actual retained Tinybench latency samples per profile: 400 measured samples and
80 warmup inspections. `--full` remains unsupported. The native baseline uses both
pdf-lib and PDF.js, comparing page count and metadata before returning its report.
Each public call retains its actual bounded owned codec process, isolation and
lifecycle; no process pool is introduced or reused to reduce measured overhead.
Other PDF operations remain functional checks and have no timing claim in this smoke.

`pdf-fixture.mjs` contains a PDF created once using pinned pdf-lib 1.17.1, one A4
page, Helvetica size 12, fixed synthetic metadata/text and fixed UTC dates of
2026-01-01. Object streams are disabled. The exact input SHA-256 is
`96a406656f863df530d5aa264f06ed5b365addbb7cdec5808173ceeced1e5799`.
The document is independent of the service under measurement and never written to
disk. Every inspection checks exact page/encryption/signature flags and metadata;
its source bytes must remain unchanged. The synthetic unsigned input does not test
signature authenticity or prove signature-policy equivalence.

At most 120 private metadata reports, each at most 2 KiB and at most 256 KiB in total,
are retained. Completion independently loads the input with pdf-lib and extracts
its searchable text with PDF.js, checking page counts, title/author and exact text.
All retained inspection reports must agree with that document. Reports export only
exact operation/report/page counts, consumed input bytes, report bytes and SHA-256
digests, then release retained values. Document bytes, title, author and text never
enter telemetry or reports. Measured latency includes actual inspection plus bounded
capture/assertion costs; independent completion checks are outside those samples.

All profiles use the same process-tree supervisor and preserve original worker
measured-window CPU/heap/GC/event-loop fields. Separate `processTreeResource` covers
whole-lifecycle Node bridge/worker/native-child CPU and RSS: startup, five-operation
verification, warmup, inspection, independent completion checks, export and physical
cleanup. Python observer and parent/collector resources are excluded. RSS sums are
sampled and non-atomic, can repeat shared pages and miss brief peaks; maximum
single-process RSS remains separate. Heap fields do not claim exact child allocation
costs. Inaccessible/truncated observations or unfinished descendants fail comparison.
The trusted controller explicitly selects a 90-second whole-profile deadline for
this cold-process inspection smoke. It covers startup, verification, 20 warmups,
100 measured inspections and cleanup, within the supervisor's existing 120-second
ceiling. Each public PDF operation retains its existing 10-second decode/operation
limit, memory bounds, permissions and isolation. The 1-MiB worker-result limit is
unchanged. This controller setting does not alter verification or other adapters.
The dedicated integration has a bounded 420-second outer timeout for four profiles
and cleanup; it does not replace any per-operation deadline.

Actual SDK privacy/drop/export checks remain active. Standard/detailed force
diagnostic samplingRatio=1, which establishes no normal production sampling budget.
The native corpus baseline does not duplicate the complete framework signature,
active-content, resource, permission, cancellation or lifecycle policies. This is
not a hostile-PDF, Unicode embedding, signature-preservation, OCR, rendering or font
fidelity test. It uses `FUNCTIONAL_PROBE`, `timed:true`, `measured:false` and
`releaseGate:false`, establishing no
calibrated observer cost, matched open-loop load, confidence intervals, performance
budget, five repetitions, one-hour soak or complete PDF performance acceptance.
No PDF, font or cryptographic parser is implemented by the tool.

The dedicated integration runs only with the same disposable opt-in:

```sh
ARKENIVA_PDF_BENCHMARK_DISPOSABLE=1 node --test tools/benchmark/test/pdf-smoke.integration.test.mjs
```

## Finite multipage functional regression

A separate test reads a native 100-page searchable PDF at the default page
limit. It checks all 1,600 nonempty text lines, their page order and positions,
finite geometry, immutable public results and unchanged input bytes. An
incremental digest reconciles every line. Only bounded synthetic data is used;
document content and metadata do not enter diagnostics.

```sh
ARKENIVA_PDF_MULTIPAGE_DISPOSABLE=1 node --test tools/benchmark/test/pdf-multipage.integration.test.mjs
```

Lower page/text-item limits must reject explicitly. The test then starts an
extraction on the single permitted lane, observes its actual isolated child
through Linux procfs and verifies that another operation is rejected rather
than queued. It aborts the owned call, awaits physical child retirement and
requires a healthy inspection on the same application. Application shutdown
must leave no child behind. The default five-second decode limit, ten-second
operation ceiling, native isolation and input/output bounds remain active.

This is finite functional and lifecycle evidence, without throughput,
exact peak-memory, hostile-PDF, font fidelity or release-budget claims.

## Checked fixed-offer inspections

An explicitly disposable runner can check one fixed-document metadata result
per offer without accumulating private metadata reports:

```sh
ARKENIVA_PDF_BENCHMARK_DISPOSABLE=1 node tools/benchmark/pdf.mjs \
  --sustained-smoke --operation inspect-fixed-one-page-pdf \
  --rate 1 --batch 1 --output /private/pdf-window
```

Batch size is exactly 1. The functional mode uses 1 second of warmup and
2 seconds of steady offers. The example's rate of 1 is a functional test load,
not certified capacity. Separately selected `--sustained-measure` uses a single
60/180-second trial. Drops and unverified results fail qualification.

Every actual result must match the fixed document's pages, encryption/signature
flags and private metadata. Validation and incremental report hashing run after
the inner inspection timer, while offered-call timings include that work.
One result is retained until validation settles; private reports do not grow
with the number of calls. Completion reconciles actual calls, input/report
bytes and digests, independently checks PDFLib metadata and PDFJS text, verifies
the unchanged input and clears owned input buffers even on failure.

STANDARD and DETAILED use .1/1 SDK sampling. Private phase and lifecycle
checkpoints remain UNVERIFIED pending independent review. Independent final
checks are included in supervised lifecycle resources, outside worker phase
resource windows. The native valid-document baseline omits public isolation,
complete security policy and limits. These results do not establish policy
equivalence, rendering/OCR, hostile-document safety, exact peak memory or opaque
buffers, calibrated capacity/overhead, repeated campaigns, soak or release
acceptance. Original interoperability and finite read smoke remain unchanged.

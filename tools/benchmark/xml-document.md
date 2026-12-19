<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Ordered XML document comparison

This bounded harness measures complete parsing and serialization through the
existing `fast-xml-parser`/`saxes` reference and the public XML capability.
The fixed document contains mixed content, namespace prefixes, leading-zero
attributes, Unicode, an escaped entity, CDATA and a comment. It uses no XSD,
network entities or temporary document files. The separate
[offline XSD comparison](xml.md) retains its existing isolation requirements.

With workspace artifacts built, run:

```sh
node tools/benchmark/xml-document.mjs --verify /absolute/new/external-directory
ARKENIVA_XML_DISPOSABLE=1 node tools/benchmark/xml-document.mjs --smoke /absolute/new/external-directory
```

The report directory must be fresh and outside the source repository, including
through symlinks. Sampling requires the explicit disposable-runner marker.
Neither command implements a full campaign or soak. `--verify` checks the three
existing interoperability documents without timing. `--smoke` additionally runs
100 measured callbacks and 20 excluded warmups per operation and profile.
Profiles are BASELINE, FRAMEWORK, STANDARD with ordinary 10% trace sampling and
DETAILED with full sampling. Every enabled profile uses the actual SDK exporter.

Each sampled profile has a bounded 120-second supervised lifecycle budget for
startup, verification, all 240 callbacks, independent checks, export and cleanup.
The facade still applies its existing 2000 ms deadline to each XML operation;
its input/output, memory, admission and hostile-document limits are unchanged.
The outer regression allows 500 seconds for four profiles and final reporting,
with a separate 510-second test watchdog. These orchestration budgets are not
operation-latency or performance-acceptance thresholds. `--verify` keeps its
original nonmeasured report shape.

Parser callbacks normalize and compare the complete ordered tree. Writer
callbacks check that their input was not changed. Both retain bounded private
results in worker memory: at most 120 per operation and 128 KiB overall. The
bound fails explicitly rather than truncating results. Completion independently
checks every retained parse result and reparses every serialized result using
the native parser. It reconciles actual callback counts against measured and
warmup phases, then clears the private results. Reports expose only counts,
byte sizes and SHA-256 summaries; the document and namespace stay private.

Raw latency includes each operation's stated validation/capture work. Completion
validation is outside micro timing but inside supervised lifecycle resources.
Those lifecycle resources also include startup, verification, warmup, exports
and cleanup. Node Worker threads share process accounting; sampled RSS is not
an exact allocation peak. Input/source hashes and a separate
`source-integrity.json` bind each report to the executed definitions.

The native reference validates syntax and namespaces and rejects DTDs. It does
not reproduce the public facade's full hostile-input policy, admission,
cancellation or Worker-thread isolation. This small document comparison makes
no streaming, large-file, policy-equivalent overhead or statistical budget
claim. Reports remain `FUNCTIONAL_PROBE`, `measured:false` and
`releaseGate:false`. Five repetitions and a one-hour soak remain separate work.

The disposable CI regression runs all four profiles through:

```sh
ARKENIVA_XML_DISPOSABLE=1 node --test tools/benchmark/test/xml-document.integration.test.mjs
```

By default the test removes its temporary reports. Operators may explicitly set
`ARKENIVA_XML_TEST_EVIDENCE_DIRECTORY` to a fresh absolute external directory to
retain the report and source-integrity receipt after every assertion passes.
The `observations` child directory also keeps bounded numeric partial checkpoints
on failure; a missing passing report or failed assertion still fails the test.
CI uploads these JSON observations on success or failure with fourteen-day
retention. Documents, private matching values and exception text remain excluded.

## Separate coordinator observations

Timed smoke reports also retain per-profile `coordinatorResource` observations:
CPU, sampled RSS and heap, event-loop utilization and delay, and GC cover the
coordinator lifecycle, collector work and observer overhead. Untimed
verification retains its existing shape. This separate scope excludes worker
processes and their threads, the Python process-tree observer and external
processes. Do not sum overlapping resource scopes, treat sampled memory as an
exhaustive peak, or infer tenant allocation from shared coordinator work.

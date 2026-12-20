# Private package archive verification

After a frozen install, use the workspace's exact pnpm version on a supported
Node runtime. Python 3, Git, npm and the existing build tools are required. No
additional Python packages are installed.

```sh
pnpm test:package-contents
python3 -B tools/security/package_contents.py /private/new-package-evidence
```

Choose a fresh absolute destination whose parent exists outside every Git
checkout. The source checkout must be clean. The command rebuilds the entire
workspace, packs each framework package with pnpm, and inspects the actual
tar archives without extracting their contents. It rejects prepack, prepare and
postpack hooks; a future hook needs a separately reviewed update to the verifier.
Current package manifests contain no such hooks.

The shared `scripts/pack.mjs` entry point verifies the root LICENSE digest and
temporarily supplies its exact bytes to the package before invoking the pinned
pnpm with scripts disabled. It removes only the copy it created, including after
pack failures. Existing files must already match; links and altered licenses
fail without replacement. Packed-example checks use the same entry point.

After inspecting the tar files, the verifier runs `npm pack --dry-run` on
the exact pnpm archives in one offline invocation. It disables lifecycle
scripts and uses a temporary home and cache. It matches each package name,
version, SHA-512 integrity value, compressed and expanded size, file count,
path and file size against the inspected archive. Missing, duplicate or
unexpected entries fail the check. The commit-bound `npm-dry-run.json`
records npm's view of the archives for the release review.

The evidence directory is private (0700). Archives, command logs and the
two JSON reports have owner-only permissions (0600). Existing destinations are
rejected. No dependency installation, package publication, version changes or
Git operations that modify history are performed.

## Content checks

The verifier checks the reviewed file allowlist, required README/changelog/legal
notices, exact root LICENSE bytes, lockstep package versions, ESM/type export
targets, private package state and resolved workspace dependency references.
Each ESM package must expose its root explicitly. Additional entry points
must use explicit public subpaths. For each entry, the verifier checks that
the JavaScript implementation and its matching TypeScript declaration are
both in the archive, even when the source and packed manifests agree.
Packed file bytes must match the fresh build and maintained documentation.
Compiled files without a corresponding owned TypeScript source fail, catching
stale output left after source removal. Duplicate entries, links, traversal,
hidden configuration, tests, raw source directories and private keys fail.
Archive inspection has compressed/expanded byte and file-count ceilings.

The optional GraphQL IDE has a separate, narrowly scoped build-artifact check.
Its owned browser entry and build script must exist. Every bundled asset must
match the finite manifest's exact size/hash, and all declared assets and bundled
dependency notices must be present. Extra chunks and the same files under any
other package remain rejected. Ordinary backend output retains the TypeScript
source-ownership check.

The report identifies the exact clean source commit and package manager,
each archive's SHA-256 and each contained file's size/hash. Declaration hashes
support review of the public API against a prior candidate. They do not prove
semantic API compatibility; review signature/default/error changes separately.
Source identity and cleanliness are checked again before the final report.
Inspect full private command logs if a command fails; incomplete output is not
a successful verification report.

## Release scope

All package manifests stay private until publication is separately authorized.
These checks verify package contents; they do not authorize npm publication or
replace packed-consumer tests, vulnerability and complete-history secret scans,
dependency license review, native platform/live-service checks, benchmark and
soak gates, mandatory remote CI, publisher identity or scope ownership checks.
Keep unrun gates explicitly pending.

The security workflow runs the rejection fixtures and rebuilds/inspects archives
from its clean checkout on Node 24. It retains archives, full command logs and
the per-file report for 14 days using the pinned artifact action. This job has
read-only repository permissions and performs no publication. A workflow
definition becomes execution evidence only after the actual run succeeds.

# BMB / AkamaiBAP online inspection

This directory adds read-only packaging checks for the locally supplied UPS iOS
AkamaiBAP reference. It uses only Python's standard library and needs no Xcode,
network, account, simulator, or SDK execution. Run commands from the repository
root with Python 3.10 or newer:

```powershell
python -m unittest discover -s online/tests -v
python -m online.inspect_framework "D:\akbmb\reference\framework\AkamaiBAP.framework"
```

For a framework that is expected to contain a simulator dylib slice:

```powershell
python -m online.inspect_framework "path\to\AkamaiBAP.framework" --require-simulator
```

Exit statuses: 0 means inspection succeeded and any requested checks passed;
1 means invalid/unreadable input; 2 means the simulator requirement failed;
3 means a supplied executable hash or bundle/install-name identity did not match. Invalid command-line arguments
also use argparse's exit status 2. JSON is printed for valid inspected inputs,
including when a requirement fails; diagnostics go to stderr.

To verify the exact locally recorded UPS executable:

```powershell
python -m online.inspect_framework "D:\akbmb\reference\framework\AkamaiBAP.framework" --expected-sha256 ae2ed59fcd5b8d850e57918803df81cca81429c8cdbc04143baf7b33f5899d00 --expected-bundle-identifier com.akamai.AkamaiBAP --expected-bundle-version 4.3.0 --expected-install-name '@rpath/AkamaiBAP.framework/AkamaiBAP'
```

The supplied hash is an identity check against a previously recorded value. It is not
a vendor signature, provenance check, or security assessment.

## Local UPS reference

[`reference/ups_akamaibap_4.3.0.json`](reference/ups_akamaibap_4.3.0.json) records
metadata from the extracted local framework. No framework binary, IPA, sensor
sample, credential, or captured key is included in this directory.

| Evidence | Observed value |
| --- | --- |
| Bundle version | 4.3.0 |
| Executable | Thin arm64, Mach-O dylib |
| `LC_BUILD_VERSION` | Platform 2 (iOS device), minimum 12.0.0, SDK 26.4.0 |
| `LC_ID_DYLIB` | `@rpath/AkamaiBAP.framework/AkamaiBAP`, current/compatibility 1.0.0 |
| Bundle supported platforms | `iPhoneOS` |
| Headers / Modules | Neither directory bundled |
| Privacy manifest | File present; contents/compliance not assessed |

All four framework files were compared directly with the single corresponding
entries in `reference/UPS_v10.37.1-AppAssassin.ipa` and match byte for byte. This
establishes consistency with the supplied archive, not a vendor-original or
trusted SDK. The snapshot is specific to that file, not a statement about all AkamaiBAP
4.3.0 distributions or the version downloaded by the existing CI workflow.

The inspector also compares embedded CodeDirectory hash tables. On this local
file, both SHA-1 and SHA-256 ordinary tables differ on 133 of 232 executable
pages, while both pre-encryption tables match all 232 pages. The Info.plist slot
differs in both directories. These are separate comparisons; ordinary hash
differences alone do not establish tampering. Independent direct-archive parsing
reproduced these results. The input remains a static metadata reference.

`embedded_signature.status` describes whether the bounded hash comparisons were
completed, unsupported or malformed. It is **not** a signing-validity result.
`cryptographic_trust_verified` is always false. CMS/certificates, signing trust,
entitlements, resource-seal policy and Apple platform acceptance are not verified
by the inspector. Unknown directory versions and scatter/partial layouts are
reported as unsupported rather than treated as successful comparisons.

## What a simulator result means

The inspector reads thin and universal Mach-O headers, validates architecture
tables and load-command bounds, and reports each slice's actual build platform.
It also validates and reports the install name from `LC_ID_DYLIB`; the optional
bundle identifier, version, and install-name gates fail with exit status 3
when the input differs.
Each slice also reports its dylib load commands in declaration order and its
`LC_RPATH` entries. Required, weak, reexport, lazy and upward loads retain their
distinct kinds. The inspector does not resolve those paths or load a library.
`ios_simulator_slice_available` requires a dylib with an explicit simulator build
platform (7) and an arm64 or x86_64 CPU type. A device arm64 CPU alone is not
explicit simulator-platform evidence. Legacy minimum-iOS commands without a
build-platform command remain unverified. Unknown platforms are reported without
being treated as simulator slices.

This is a metadata check. It does not establish ABI/link compatibility, vendor
support, successful initialization, signing validity, or runtime behavior. It
cannot detect whether an earlier tool altered platform fields. Existing CI has
empirically completed simulator builds/runs using the project's mechanics; those
results are separate evidence and are preserved. The local UPS reference has not
been loaded or tested in a simulator during this work.

The historical 4.2.0 workflow calls `patch_sim.py` to change device platform
metadata before ad-hoc signing. Those runs therefore do not prove that its input
was a vendor-built simulator slice. Equally, the 4.3.0 reference's device platform
declaration establishes its original build target; it does not by itself prove
whether a derived binary can execute in a simulator. Such execution and API
compatibility remain unverified for this exact input.

The pinned 4.3.0 framework declares 18 required and 14 weak loads, all naming
Apple system or Swift libraries. It declares no direct load of the historical
`AkamaiBAP-companion` framework, and the source UPS IPA contains no such companion.
The 4.2 workflow's unconditional companion copy is therefore not evidence of a
4.3 dependency. Runtime `dlopen`, host-level dependencies and Apple shared-cache
resolution remain unverified. The build preflight includes this per-slice load
inventory and explicitly keeps runtime dependency resolution unverified.

For supported BMB integration, obtain the authorized framework/XCFramework,
matching headers/modules and integration instructions for its release. Inspect
the intended inner `.framework` separately for each XCFramework slice. This tool
does not resolve XCFramework selection or combine simulator/device packages.
Use the vendor's documented initialization/public API with the intended app's
configuration; exported symbol names alone are insufficient to reconstruct an
API contract. No initialization, sensor collection, hook, or request is performed
by these checks.

Apple describes the platform distinction in
[TN3117](https://developer.apple.com/documentation/technotes/tn3117-resolving-build-errors-for-apple-silicon).
Akamai's public [Bot Manager guidance](https://techdocs.akamai.com/cloud-security/docs/handle-adversarial-bots)
identifies the mobile SDK; detailed integration material is customer-gated.
No public vendor support matrix for this particular local package was verified.

## Test coverage and repository audit

Synthetic fixtures cover device and simulator platforms, arm64/x86_64,
endianness, universal 32/64-bit architecture tables, legacy/unknown platforms,
truncated/overlapping/mismatched structures, missing inputs, plist claims that
disagree with binary metadata, path traversal, hash checks and read-only behavior.
These fixtures contain no vendor code or production-format sensor data. Signature
fixtures compare ordinary and pre-encryption tables independently, including
primary/alternate directories, malformed tables and universal slice offsets.
Two real-symlink subtests are skipped on Windows when link creation is denied;
the test suite does not change host privileges. The explicit-proxy tests replace
the HTTP library with a stub and assert no session is created for missing or
blank configuration.

[`actions-audit.md`](actions-audit.md) records the inspected historical CI
failures and their existing fixes. The legacy sources, simulator patcher,
and captured artifacts are preserved. Workflow scheduling and preflight changes
are described below. The embedded proxy
credential in `test_sensor.py` is replaced by `HARNESS_PROXY`, which must be set
outside the source if an independently authorized caller needs that existing
option; missing or blank settings fail before input reading or session creation.
No live replay/probing command was run or added. A previously published
credential remains in Git history; removing a literal from HEAD does not revoke
it or rewrite history.

The online tests run locally. The Windows test run does not establish native BMB build
or runtime compatibility.

## Retained run lifecycle checks

Use `python -m online.inspect_run path/to/harness-output.zip --expected-version 4.3.0`
to inspect saved artifacts without extracting them or returning payloads. Add
`--expected-framework-sha256 <64-hex-digest>` when a run records that identity.
Add `--expected-phase 3` to require that phase's completion and repeat
`--expected-case docs_name` for every intended case to require the exact set.
Exit 0 means the selected lifecycle/provenance checks passed; 1 means the input
could not be inspected; 2 means the available evidence fails a requested check.
Log identity declarations are not independent verification of a binary hash.

The reader checks completion in the latest appended session, classifies actual
Darwin fatal signal records separately from SIGTERM, and rejects ambiguous
cumulative sessions for acceptance. An empty `crash.log` is not a crash; a
nonempty file without a recognized signal record remains inconclusive. Each
recognized artifact case needs both lifecycle and crash-log evidence. No case
logs also fails acceptance. Missing or unexpected cases fail when expected case
names are supplied. A requested phase that differs from the completion marker,
repeated completion markers and multiple phase requests also fail acceptance.
The latest session PID is retained for comparison with separately saved Apple
crash reports; old cumulative crash records still have no reliable session binding.

The output contains an archive hash, version and lifecycle markers, and numeric
signals. It excludes sensor samples, network bodies, defaults, URLs and raw stack
frames. ZIP members are read in place with individual and aggregate size bounds;
duplicate case logs are rejected. These checks do not establish SDK behavior or
successful service responses.

## Exact 4.3.0 build preflight

`python -m online.build_preflight reference/framework/AkamaiBAP.framework --target simulator`
checks the actual input against the recorded 4.3.0 executable hash, bundle
identifier/version, executable name, and install name. Use `--target device`
for an iOS device build input. Optional `--output new-report.json` creates a
new diagnostic evidence file; an existing file is never overwritten.

The result records identity, declared target platform and Apple developer tools
independently. On macOS it only queries `xcrun` for the selected SDK path and
compiler path. It never loads the SDK or compiles/runs the operational harness.
The supplied 4.3.0 reference passes identity checks and declares an iOS device
target. Its simulator preflight therefore fails; on this Windows host the Apple
toolchain is also unavailable. A platform-modified executable has a different
hash and fails the original input identity check.

Exit 0 means these preflight requirements passed; exit 1 means inspection or
evidence-file creation failed; exit 2 means one or more concrete build blockers
were recorded. A passed preflight does not establish ABI, linking, signing or
runtime success. A new vendor simulator artifact needs its own recorded identity
and integration verification, rather than the device reference's hash.

## `sim-harness4.3` branch workflow

The `sim-harness4.3` workflow is dedicated to the UPS 4.3 input. Set repository
variable `UPS43_PACKAGE_URL` or the manual dispatch input `ups43_package_url`
to an HTTPS location for the supplied UPS IPA or its exact framework subset.
An absent source produces a diagnostic error. There is no fallback download.

`online.prepare_ups43` verifies the original IPA SHA-256 before selecting its
framework. A framework-only ZIP must contain exactly the four files listed in
[`reference/ups43_source.json`](reference/ups43_source.json), under
`AkamaiBAP.framework/`. Each member's size and SHA-256 must match before staging.
Duplicate, extra, symlinked or encrypted package members are rejected. The
destination must be new, so existing files cannot be overwritten. The exact
source IPA and framework hashes are preserved in the diagnostic output.

To prepare the existing local input:

```powershell
python -m online.prepare_ups43 reference/UPS_v10.37.1-AppAssassin.ipa new-staging/AkamaiBAP.framework
python -m online.build_preflight new-staging/AkamaiBAP.framework --target simulator
```

The workflow runs tests, stages that pinned source, and evaluates the simulator
preflight. Its JSON and text diagnostics upload as `ups43-preflight` with
seven-day retention. No SDK binary is published by these steps. The supplied
device framework passes identity checks but fails the simulator declaration gate.
Mac tooling is available on the GitHub runner; a native 4.3 runtime result is
still unverified. The legacy FedEx/control native build, request and simulator
steps have been removed from this UPS diagnostic workflow. Historical source
and captured artifacts remain available for comparison.

Both workflows use the same `bmb-ios-runner` concurrency group across branches,
with `queue: max` and `cancel-in-progress: false`. Probe jobs additionally form
a sequential dependency chain, so those jobs do not overlap within one run.
Earlier workflow revisions without that group are outside this scheduling guard;
check existing Actions runs before publishing or starting this revision.

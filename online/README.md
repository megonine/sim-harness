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
3 means a supplied executable hash did not match. Invalid command-line arguments
also use argparse's exit status 2. JSON is printed for valid inspected inputs,
including when a requirement fails; diagnostics go to stderr.

To verify the exact locally recorded UPS executable:

```powershell
python -m online.inspect_framework "D:\akbmb\reference\framework\AkamaiBAP.framework" --expected-sha256 ae2ed59fcd5b8d850e57918803df81cca81429c8cdbc04143baf7b33f5899d00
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
workflows, and captured artifacts are preserved. Only the embedded proxy
credential in `test_sensor.py` is replaced by `HARNESS_PROXY`, which must be set
outside the source if an independently authorized caller needs that existing
option; missing or blank settings fail before input reading or session creation.
No live replay/probing command was run or added. A previously published
credential remains in Git history; removing a literal from HEAD does not revoke
it or rewrite history.

The online tests can be run locally without triggering the existing production-
connected workflows. The audit branch is pushed with ; native BMB
build/runtime verification is not claimed from the Windows test run.

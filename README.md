# UPS AkamaiBAP 4.3 diagnostics

This branch checks the AkamaiBAP framework from the supplied UPS Mobile 10.37.1 IPA.
The expected framework version is 4.3.0, and its executable SHA-256 is
`ae2ed59fcd5b8d850e57918803df81cca81429c8cdbc04143baf7b33f5899d00`.

The `sim-harness4.3` GitHub Actions workflow runs on `macos-15`. It validates
the supplied UPS package, stages only the four pinned framework files, and
reports simulator platform and Apple toolchain checks. Set `UPS43_PACKAGE_URL`
as a repository variable, or supply `ups43_package_url` when dispatching.
No source configured means a diagnostic failure; there is no fallback package.

See [the input preparation and preflight instructions](online/README.md).
The four source-file hashes are recorded in [ups43_source.json](online/reference/ups43_source.json).
The supplied 4.3 input declares an iOS device platform and currently fails the
simulator declaration requirement. Runtime 4.3 compatibility remains unverified.

Both workflows share one queue across branches. Probe jobs run sequentially.
The workflow uploads metadata diagnostics with seven-day retention.

The historical `main.m`, plists, patcher and `artifact_v10/` describe earlier
4.2 experiments. This branch's UPS diagnostic workflow does not execute those
FedEx/control harness stages.

Credentials belong outside tracked source. The existing proxy utility reads
`HARNESS_PROXY` from the environment.

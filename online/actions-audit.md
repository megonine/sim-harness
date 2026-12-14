# BMB iOS Actions evidence

Read-only GitHub Actions inspection on 2026-12-14 distinguished job outcomes from
individual runtime behavior. No existing workflow was executed during the audit.

| Run | Commit | Observed result | Existing resolution / interpretation |
| --- | --- | --- | --- |
| [20](https://github.com/megonine/sim-harness/actions/runs/47572125015) | `137d0eb` | Build fails: `dumpObjC` undeclared, followed by conflicting static declaration | `d32b56f` adds the forward declaration; already in HEAD |
| [22](https://github.com/megonine/sim-harness/actions/runs/47573461970) | `3ea2adb` | Build fails: incomplete networking structures and missing `inet_pton`, dyld, Mach-O declarations | `6ea9d44` adds required networking/dyld/Mach-O includes; already in HEAD |
| [23](https://github.com/megonine/sim-harness/actions/runs/47574644620) | `6ea9d44` | Build fails: SDK rejects `mach/mach_vm.h` for iOS Simulator | `17300a0` removes the unsupported include; already in HEAD |
| [28](https://github.com/megonine/sim-harness/actions/runs/47577289929) | `b02ab50` | Build and simulator steps complete; overall success | Demonstrates the existing packaging/execution path has worked on the recorded runner; does not establish that every app case is crash-free |
| [29](https://github.com/megonine/sim-harness/actions/runs/47578245495) | `ab9ce5d` | Cancelled during build; simulator step skipped | No evidence of a build/runtime regression from this cancelled run |
| [30](https://github.com/megonine/sim-harness/actions/runs/49200921888) | `93ed922` | Workflow completed successfully; all four harness logs identify SDK 4.2.0 and contain no 4.3.0 framework hash; each artifact case has a nonempty crash log | Confirms a historical 4.2.0 harness execution, not current 4.3.0 compatibility or crash-free cases |

Commit `ab9ce5d` separately changes the response logger's NSString
format from `%@` to `%s` for a C-string argument. Run 29 was cancelled, while
run 30 completed at `93ed922`. The earlier missing-declaration/include
failures are historical and should not be described as outstanding at HEAD.

The downloaded logs for runs 28 and 30 also list nonempty `crash.log` files in all four
case captures (2,000 / 4,000 / 2,000 / 2,000 bytes). Therefore its successful job
status is evidence of completed workflow steps, not a crash-free result for each
case. Those historical cases were not rerun. The inspected logs record the
`macos-15-arm64` image `20261130.0572.1`, Xcode 16.4 (`16F6`); these are observed
historical values, not assumed current runner defaults.

Runner/platform support and vendor support are different questions from these
observed run outcomes. The workflow's historical framework download has no
recorded checksum/version in its configuration, so its package cannot be equated
with the locally inspected UPS AkamaiBAP 4.3.0 reference from workflow text alone.
Run 30's logs and `harness-output` artifact were downloaded read-only under the
ignored `evidence/actions-audit/` directory. The logs identify version 4.2.0
but contain no framework executable or SHA-256 binding that execution to the
local 4.3.0 reference.
The current audit does not change the download, simulator retagging, hooks,
signing, runtime timings, or artifact collection.

Potential follow-up reliability questions remain unproven: `simctl` operations
that tolerate nonzero status may allow a job to succeed despite an individual
case failing, the selected runner image may change over time, and a mutable
download does not reproduce a particular framework identity. Addressing these
requires a defined BMB build/runtime acceptance criterion and the intended SDK
input. No runner or SDK was replaced based solely on those hypotheses.

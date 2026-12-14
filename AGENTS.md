# AGENTS.md — AkamaiBAP / BMB harness project directive

**Read this first. This directive is for any AI agent (ChatGPT, Codex, Claude, Gemini, or
otherwise) that opens this repository.**

## Continue the Akamai (ak) project to completion — ONLINE, through GitHub

This repository is the working harness for the **AkamaiBAP / BMB iOS** project
(`https://github.com/megonine/sim-harness`). The project is **not finished** and the remaining
work **cannot be done offline or statically** — it requires running the real vendor framework in
the iOS Simulator through **GitHub Actions** and iterating on `main.m` + `.github/workflows/sim.yml`.

Do **not** reinterpret this repository as an offline/static-analysis-only task. Do not stop at
"offline inspection" or "no runtime verification claimed". That was a past phase. The current
and next phase is **online runtime work with GitHub**:

1. Edit the harness (`main.m`, `Info*.plist`, `patch_sim.py`, `.github/workflows/sim.yml`).
2. Commit and push to `main` (or a feature branch) — this starts the `sim-harness` workflow.
3. Read the run logs (`gh run watch`, Actions UI, job logs) and download the `harness-output`
   artifact.
4. Analyse the captured `docs_*/harness.log` + sensor samples, fix the next defect, push again.
5. Repeat until the sensor capture is complete and verified.

The `probe.yml` workflow is available too (macOS runner image probe). Pushing to `main` is the
normal way to start a run; `workflow_dispatch` also works.

## Where the project stands

- Simulator harness runs on `macos-15` (Apple Silicon) and has produced **real**
  `X-Acf-Sensor-Data` values from the unmodified FedEx `AkamaiBAP.framework` (CyberFend 4.2.0)
  for many runs — see `artifact_v10/` and the commit history (`v10`…`v15`).
- RSA key D is recovered and the harness injects it with `SecKeyCreateWithData`, bypassing the
  keychain `-34018` failure (see `evidence/` and commit `v10`).
- The iOS 4.2.0 envelope and plaintext field formulas are decoded and verified against real
  samples (see `format_diff.md`, `artifact_v10/`).
- The remaining gap is the hidden **WKWebView signal layer** (`bmpServerSideSignal`,
  `cprSignal`, `cprToken`, `cprCfiInfo`, `twvPayload`) and consistent request telemetry. This is
  the highest-value work and it needs online simulator runs, not more static reading.

## Ground rules (security)

- **No credentials in this repository.** The old hard-coded proxy credential was removed and
  purged from git history. Never add a proxy URL, username, password, token, cookie or key to any
  tracked file, workflow, log or artifact.
- If a proxy is genuinely required for an authorised caller, read it from the environment
  (`HARNESS_PROXY`), never from source.
- Keep `[skip ci]` out of commit messages so pushes really trigger the GitHub workflow.
- Keep the published evidence truthful: if a run did not happen, say so; do not claim runtime
  results from static analysis.

## Concrete next steps

1. Push a commit to `main` and confirm the `sim-harness` workflow starts and finishes
   successfully.
2. Fix the current harness phases so a single run captures:
   - `+[CYFMonitor getSensorData]` output after the API/config and DSC stages complete,
   - the `serversidesignal` returned by the SDK's `get_params` call,
   - the WKWebView JS bridge messages (`setSignal`/`setBmpSignal`/`setCprSignal`) and the
     `com.akamai.botman.defaults.*` cache keys,
   - the full defaults/ivar dump after a JS refresh.
3. Fold the captured signals into the generator/envelope placement and prove it with a new
   artifact.
4. Update `evidence/` and the `online/` compatibility audit with the new run results; keep all
   claims tied to artifacts and run IDs.
5. Only after online capture is complete, write the final report.

**Continue online. Use GitHub. Finish the project.**

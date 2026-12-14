# AkamaiBAP / BMB iOS harness (online runtime project)

Simulator harness for the AkamaiBAP (BMB) iOS framework, exercised through **GitHub Actions**
(`macos-15`, iOS Simulator) so real sensor output can be captured and analysed.

**Project status: in progress — continue it online via GitHub, not as static/offline analysis.**
See [AGENTS.md](AGENTS.md) for the full directive for AI agents, current state and next steps.

- Workflow: `.github/workflows/sim.yml` (runs on push to `main` and `workflow_dispatch`)
- Harness source: `main.m`, `Info*.plist`, `patch_sim.py`
- Captured real samples: `artifact_v10/`
- Evidence and reviews: `evidence/`
- Compatibility audit (online/offline packaging checks): `online/`

No credentials belong in this repository. Use `HARNESS_PROXY` from the environment if an
independently authorised caller needs a proxy; the old embedded proxy was removed and purged
from history.

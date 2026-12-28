# Working on Artifact Handoff

Read the [project terms](LICENSE) before sharing changes. For restricted material, ask the maintainer whether contributions are accepted before distributing modified code. Report security concerns through [the private reporting process](SECURITY.md).

1. Start from an isolated copy and record the source commit.
2. Reproduce the issue with synthetic data, starting from [this example](tests/Nobodyworld.ArtifactHandoff.Multipart.Smoke/Program.cs) where applicable.
3. Keep changes focused. Add a regression check and update [current scope](docs/STATUS.md) if behavior changes.
4. Follow the [source checks](README.md). Run `python scripts/check-public-source.py` with Python 3.10 or later. Include the commands, observed results and anything still unverified.

Keep credentials, personal exports, local profiles, licensed datasets and generated builds out of contributions. For dependency changes, update the matching lockfile with the declared toolchain and review the resolved packages.

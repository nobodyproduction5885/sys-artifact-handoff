# Artifact Handoff · Current scope

Package transfer artifacts and inspect receipts with a Windows .NET toolset. Private consumer matching is disabled.

Build the application project under src explicitly. Use disposable files to test multipart transfer and verify receipts independently of the disabled private consumer.

## Validation boundaries

Start with the [source instructions](../README.md) and the [example or implementation](../tests/Nobodyworld.ArtifactHandoff.Multipart.Smoke/Program.cs). Compare the observed result with the expected behavior before relying on it.

Use the project path explicitly. The smoke project and native desktop acceptance each have a separate entry point.

Run `python scripts/check-public-source.py` with Python 3.10 or later for an offline link and inventory check. It does not install dependencies, start a service or validate application behavior.

## Roadmap and limits

The status labels below come from source or project notes. A TODO records an idea without a delivery date or commitment.

- **Disabled** · Private consumer receipt matching is unavailable. [Source](../src/Nobodyworld.ArtifactHandoff/ConsumerObservation.cs)

## Test references

- [`tests/Nobodyworld.ArtifactHandoff.Goalpost.Smoke/Program.cs`](../tests/Nobodyworld.ArtifactHandoff.Goalpost.Smoke/Program.cs)
- [`tests/Nobodyworld.ArtifactHandoff.Multipart.Smoke/Program.cs`](../tests/Nobodyworld.ArtifactHandoff.Multipart.Smoke/Program.cs)
- [`tests/Nobodyworld.ArtifactHandoff.Native.Acceptance/Program.cs`](../tests/Nobodyworld.ArtifactHandoff.Native.Acceptance/Program.cs)

## Reporting results

Record the commit, operating system, tool versions, exact command and observed output. Distinguish source checks from interactive use, installation and release qualification. Mark checks that require unavailable inputs as unverified.

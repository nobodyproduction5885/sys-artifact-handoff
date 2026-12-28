# Artifact Handoff

**Developer tool** · Source under review

Package transfer artifacts and inspect receipts with a Windows .NET toolset. Private consumer matching is disabled.

[Current scope](docs/STATUS.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Try a small example

Start with [`tests/Nobodyworld.ArtifactHandoff.Multipart.Smoke/Program.cs`](tests/Nobodyworld.ArtifactHandoff.Multipart.Smoke/Program.cs).

Use fictional files and an empty destination. Verify the reconstructed bytes and part order, then check the behavior for a missing part. Native clipboard delivery requires a separate session.

## Scope and data

Build the application project under src explicitly. Use disposable files to test multipart transfer and verify receipts independently of the disabled private consumer.

Use fictional inputs in a separate workspace. Keep credentials, personal data, exports and backups outside the checkout.

## Check the source

Use the .NET SDK specified in [global.json](global.json) on Windows. Start in a clean checkout at the repository root.

```sh
dotnet build src/Nobodyworld.ArtifactHandoff/Nobodyworld.ArtifactHandoff.csproj -c Release
```

Use the project path explicitly. The smoke project and native desktop acceptance each have a separate entry point.

These checks cover selected components. See [validation boundaries](docs/STATUS.md) before using the results to assess a release.

## License

[Source-available evaluation](LICENSE) applies to the original project material. Third-party components retain their own terms.

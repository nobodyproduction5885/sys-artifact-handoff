# Security policy for Artifact Handoff

## Reporting a problem

Use [GitHub private reporting](https://github.com/nobodyproduction5885/sys-artifact-handoff/security/advisories/new) if the repository offers it. If the form is unavailable, open an issue asking only for a private contact. Keep technical details private until a channel is agreed.

Include the affected commit, operating system, dependency versions, impact and a minimal example using fictional data. Remove credentials, identifying details, logs containing personal paths and private project files. Never post sensitive material in a public issue.

## Review scope

Reports about the current default branch are useful for this source edition. No release support window or response time is guaranteed. See the [project limits](docs/STATUS.md).

Build the application project under src explicitly. Use disposable files to test multipart transfer and verify receipts independently of the disabled private consumer.

Use an isolated copy for evaluation. Inspect installation scripts and dependencies before enabling them. Keep local listeners on loopback unless you have reviewed authentication and network access. Protect backups independently from the checkout.

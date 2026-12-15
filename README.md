# batten-core

Open-source privacy & anti-telemetry rule catalog, read-only state readback engine, and audit CLI for **Batten** on macOS.

- **Zero external dependencies**: Pure Swift + Apple Foundation for maximal auditability.
- **Real state readback**: Inspects `defaults`/plists, MDM profiles, JSON configs, shell environments, and LaunchAgents without blindly mutating your system.
- **Transparent actions**: Generates exact copyable commands and `.mobileconfig` previews for every rule.
- **License**: Mozilla Public License 2.0 (`MPL-2.0`). The `Batten` name, logo, and signed desktop application are trademarks of their respective owner.

## CLI Usage

```bash
swift run batten scan
swift run batten scan --only-exposed
swift run batten scan --json
swift run batten inspect macos.adlib.personalized-ads
swift run batten validate
```

## Contributing Rules

Rules live under `Sources/BattenCore/Rules/*.json`. Run `swift test` and `swift run batten validate` before opening a pull request.

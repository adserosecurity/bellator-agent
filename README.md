# Bellator Agent

Endpoint security agent for AI tool monitoring and policy enforcement. Part of the [Bellator](https://bellator.io) platform.

## What it does

- **bellator-agent** — Background service that monitors AI tool usage (Claude Code, Cursor, etc.), enforces security policies, and reports to the Bellator platform.
- **bellator-hook** — Claude Code hooks integration for real-time policy enforcement.

## Quick Install

Get an enrollment token from your Bellator dashboard, then run the one-liner for your OS:

### macOS / Linux

```bash
curl -fsSL 'https://YOUR-BELLATOR-SERVER/api/v1/agent/install.sh' | \
  BELLATOR_TOKEN='YOUR_TOKEN' BELLATOR_SERVER='https://YOUR-BELLATOR-SERVER' bash
```

### Windows (PowerShell as Administrator)

```powershell
$env:BELLATOR_TOKEN='YOUR_TOKEN'; $env:BELLATOR_SERVER='https://YOUR-BELLATOR-SERVER'; irm 'https://YOUR-BELLATOR-SERVER/api/v1/agent/install.ps1' | iex
```

## Building from Source

```bash
go build -o bin/bellator-agent ./cmd/bellator-agent
go build -o bin/bellator-hook ./cmd/bellator-hook
```

## Architecture

```
cmd/
  bellator-agent/    # Agent entry point
  bellator-hook/     # Hook entry point
internal/
  collector/         # Data collectors (Claude Code, network, filesystem, behavioral)
  config/            # Configuration management
  enrollment/        # Device enrollment
  hookdaemon/        # Claude Code hooks daemon
  hookmanager/       # Hook lifecycle management
  policystream/      # Real-time policy streaming
  shipper/           # gRPC event shipping
  sigmanager/        # Signature management
  store/             # Local state store
  updater/           # Auto-update
  version/           # Version info
pkg/
  proto/             # Protobuf definitions
scripts/
  install.sh         # macOS/Linux installer
  install.ps1        # Windows installer
```

## License

Proprietary. See [bellator.io](https://bellator.io) for licensing information.

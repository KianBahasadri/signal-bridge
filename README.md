# Signal Bridge

Two-way AES-256-GCM encrypted bridge between a Signal group chat (`Tech Bros 2`, via `signal-cli`) and a Discord server (`DISCORD_GUILD_ID`), hosted on Guaranine and paired with an XSS-immune Firefox Manifest V3 extension.

## Quick Start

1. Copy `.env.example` to `.env` and fill in `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID`, and `SIGNAL_ACCOUNT`.
2. Deploy to Guaranine (`k8s/stack.yaml`) and link `signal-cli` — see [docs/guaranine-deployment.md](docs/guaranine-deployment.md).
3. Sign and install the Firefox extension:
   ```bash
   ./extension/sign.sh
   ```
   Then open the extension popup, enter your `DISCORD_GUILD_ID`, and open that Discord server in Firefox.

## Documentation

See [docs/README.md](docs/README.md) for architecture, crypto/XSS details, extension packaging, and Guaranine deployment instructions.

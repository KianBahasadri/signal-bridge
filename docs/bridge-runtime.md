# Bridge Runtime

The bridge lives under `bridge/` and runs on Node.js 22+ using only built-in modules (`node:crypto`, `node:child_process`, `node:http`, `node:readline`, `fetch`, `WebSocket`) with zero third-party npm dependencies.

## Components

| File | Role |
| --- | --- |
| `bridge/index.js` | Loads `.env` (for local runs), parses configuration, wires two-way message routing and echo suppression, and serves `GET /healthz` on port `8080`. |
| `bridge/signal.js` | Spawns `signal-cli --config <dir> -a <account> jsonRpc`, resolves `Tech Bros 2` via `listGroups` (or uses `SIGNAL_GROUP_ID`), streams incoming `receive` notifications, and sends group replies with bounded RPC timeouts (`15s`). |
| `bridge/discord.js` | Talks to Discord REST v10 (`10s` timeout per request, rate-limit `429` retry) and Gateway v10 (`GUILDS \| GUILD_MESSAGES \| MESSAGE_CONTENT`) with jittered heartbeats, session resume, and exponential backoff reconnects. |
| `bridge/crypto.js` | Hard-coded shared AES-256-GCM key, encryption/decryption, and chunking (details in [crypto-and-xss.md](crypto-and-xss.md)). |

## Message Flow

- **Channel resolution:** On startup, `DiscordClient.resolveChannel()` either verifies `DISCORD_CHANNEL_ID` belongs to `DISCORD_GUILD_ID` (failing fast on mismatch) or finds/creates the text channel named `DISCORD_CHANNEL_NAME` (default `tech-bros-2`) inside `DISCORD_GUILD_ID`, and ensures the channel description (`topic`) contains `https://github.com/KianBahasadri/signal-bridge/releases/latest`.
- **Signal → Discord:** `extractSignalGroupMessage()` handles both incoming `envelope.dataMessage` messages and `envelope.syncMessage.sentMessage` messages sent from your own Signal phone to the target group, including reply quotes and attachments. Messages are encrypted into `[SB1:...]` envelopes and any attachments (`<= 8 MiB`) are read from `<SIGNAL_CLI_CONFIG_DIR>/attachments/`, encrypted into `att-<idx>.sb1`, uploaded via Discord multipart `FormData` with `allowed_mentions: { parse: [] }`, and unlinked locally after forwarding.
- **Discord → Signal:** `DiscordClient` forwards non-bot `MESSAGE_CREATE` events from the resolved channel in `DISCORD_GUILD_ID`. If `DISCORD_ALLOWED_USER_IDS` is set, messages from other users are dropped. By default (`ALLOW_PLAINTEXT_DISCORD_TO_SIGNAL=false`), only `[SB1:...]` messages that decrypt cleanly with the configured key and guild AAD are sent to the Signal group; any accompanying `.sb1` attachments from `cdn.discordapp.com` / `media.discordapp.net` are downloaded, decrypted to `/tmp`, forwarded via `signal-cli` `send.attachments`, and unlinked in `finally`.
- **Echo loop prevention:** `EchoTracker` records the Signal timestamp and body returned by `signal-cli`'s `send` RPC for 120 seconds. When Signal sends back the matching `syncMessage.sentMessage` echo, the bridge drops it instead of re-posting it to Discord.

## Environment Variables

See `.env.example` for the full template:

- Required: `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID`, `SIGNAL_ACCOUNT`.
- Optional: `DISCORD_CHANNEL_ID`, `DISCORD_CHANNEL_NAME` (`tech-bros-2`), `DISCORD_ALLOWED_USER_IDS`, `ALLOW_PLAINTEXT_DISCORD_TO_SIGNAL` (`false`), `SIGNAL_GROUP_NAME` (`Tech Bros 2`), `SIGNAL_GROUP_ID`, `SIGNAL_CLI_CONFIG_DIR` (`/var/lib/signal-cli`), `SIGNAL_CLI_BIN` (`signal-cli`), `HEALTH_PORT` (`8080`).

## Tests

Run `node --test test/*.test.js` from the repo root to exercise crypto interop, `signal-cli` JSON-RPC handling, Discord channel resolution, echo suppression, and XSS guards.

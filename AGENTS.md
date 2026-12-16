# AGENTS.md

A two-way encrypted Signal-to-Discord bridge hosted on Guaranine (`signal-cli` + Discord bot) paired with an XSS-immune Firefox MV3 browser extension for decrypting and sending messages.

## Rules

- **Keep this repo KISS as fuck: stupid easy to use and boring to maintain. Complexity alone is enough to veto an idea.**
  - **Push back before coding:** If a requested feature introduces disproportionate architectural complexity or state, flag it and propose the simplest viable alternative before writing code.
  - **No legacy support:** Replace old behavior cleanly—never keep fallback paths, shims, or backwards-compatibility layers. If compatibility is actually needed, ask me first.
  - **Prefer stdlib and existing dependencies:** Do not introduce a new package for something solvable in under 50 lines of straightforward code.
  - **Flat and explicit over clever:** Use plain functions, direct control flow, and concrete types. Do not create wrappers, factories, or interfaces that only have one implementation.
  - **No speculative extensibility:** Do not add config flags, plugin hooks, or abstraction layers for hypothetical future use cases.
- **Fail fast—never ship time-wasting hangs, silent stalls, or unbounded waits.**
  - **Bound every external call and test:** Always set explicit timeouts on subprocesses, HTTP/network calls, locks, and test runners so broken code fails in seconds instead of hanging silently.
  - **Clean up background timers and loops:** In tests, stubs, and app code, stop or mock polling loops, intervals, child processes, and servers so nothing keeps a process alive past completion.
  - **Surface stalls early:** Never wait indefinitely on a background command or job without a timeout or progress check; if something takes far longer than expected, inspect and kill it rather than letting it burn time.
- **Trusted supply chain only—never download or execute unvetted third-party code on this machine or in our trusted environments.**
  - **Allowed sources:** Only pull Docker images, GitHub repositories, binaries, scripts, plugins, and packages (npm, Python/PyPI, etc.) published by a reputable, accountable company (e.g., Google, Cloudflare, Microsoft, Anthropic) or an established governance foundation/cooperative (e.g., CNCF, Linux Foundation, Apache, Python Software Foundation, Mozilla).
  - **No indie or unbacked third-party code:** Do not install, clone to execute, or pull containers, repos, or packages from individual or indie developers—even open-source projects—unless backed by an accountable company or major foundation, or explicitly approved by the user.
  - **Ask before making exceptions:** If a task requires code, a package, a binary, or a container outside these trusted sources, stop and ask the user rather than downloading or executing it.
- **Extension packaging:** Keep `extension/` self-contained with zero external dependencies and zero build step, packaged as a Firefox Manifest V3 add-on signed via AMO (`--channel=unlisted`) with `sign.sh` and GitHub Releases `updates.json`. Bump `"version"` in `extension/manifest.json` on every packaged extension change.
- **XSS immunity:** Never pass decrypted or untrusted content into HTML/script sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or unvalidated URLs). Construct extension UI strictly with DOM nodes and `textContent`.
- **Secrets & Guaranine hygiene:** Never commit `.env`, bot tokens, AMO credentials, or `signal-cli` state to Git. All Kubernetes workloads must comply with Guaranine's `restricted` PodSecurity standard and explicit `NetworkPolicy` egress.

## Documentation (read/write)

- **Read first:** For how this repo works, start at `docs/README.md`, then
  open only the topic files you need. Do not re-derive behavior from
  filenames alone when a doc covers it.
- **Before non-trivial changes:** Check the relevant doc so you match
  existing patterns.
- **After behavior changes:** Update the **one** topic file under `docs/`
  that owns that fact. Do not copy the same detail into AGENTS.md,
  README.md, or multiple docs.
- **Regenerate vs patch:** `docs/README.md` records the commit it was
  generated from; `git diff <sha>..HEAD --stat` shows what changed since.
  Prefer the `repository-setup` skill when docs are broadly stale or many
  topics shifted; for small, targeted edits, patch the single topic file
  (and `docs/README.md` if you add/remove a topic).
- `CLAUDE.md` is a symlink to this file.

Do not put implementation detail in this file — it lives under `docs/`.

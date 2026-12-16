# Documentation

- [bridge-runtime.md](bridge-runtime.md) — Node.js stdlib bridge (`signal-cli` JSON-RPC, Discord REST/Gateway v10, two-way routing, echo suppression, env vars, and tests).
- [crypto-and-xss.md](crypto-and-xss.md) — AES-256-GCM wire envelope (`[SB1:...]`), Guild-ID AAD binding, chunking, key isolation, and XSS-immunity guarantees.
- [extension.md](extension.md) — Firefox MV3 extension architecture, permissions, encrypted reply composer, local signing (`sign.sh`), and GitHub Releases auto-updates.
- [guaranine-deployment.md](guaranine-deployment.md) — Non-root Dockerfile, `k8s/stack.yaml` restricted PodSecurity/NetworkPolicy manifests, Secret loading, and one-time `signal-cli` linking.

_Generated from commit `c9e11ad` on 2026-12-15._

## Notes

- Docs are AI-generated, after-the-fact, and implementation-accurate rather than design-accurate.
- Information should not be repeated anywhere else; each topic lives in exactly one file.
- Experiments, dead-ends, and reverted features should get their own doc files.
- Keep each doc file under ~400 lines; past that, split by sub-topic and list each part in this README.

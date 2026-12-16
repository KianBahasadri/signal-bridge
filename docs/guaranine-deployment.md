# Guaranine Deployment

## Container Image

`bridge/Dockerfile` builds a non-root (`1000:1000`) `linux/amd64` image from official `docker.io/library/node:22-bookworm-slim` plus the SHA-256-verified `signal-cli` `0.14.11` Linux native binary (`AsamK/signal-cli`).

`.github/workflows/bridge-image.yml` builds and pushes `ghcr.io/<owner>/signal-bridge:latest` (and `:<sha>`) on pushes to `main` touching `bridge/**`.

## Kubernetes Manifests (`k8s/stack.yaml`)

- **Namespace:** `signal-bridge` with `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` (`latest`).
- **Storage:** `PersistentVolumeClaim/signal-data` (`1Gi`, `ReadWriteOnce`, default `openebs-hostpath` `StorageClass`) mounted at `/var/lib/signal-cli`. Deployment uses `strategy: Recreate` because the PVC is node-local.
- **Security context:** `automountServiceAccountToken: false`, `runAsNonRoot: true`, UID/GID `1000`, `fsGroup: 1000`, `fsGroupChangePolicy: OnRootMismatch`, `supplementalGroupsPolicy: Strict`, `readOnlyRootFilesystem: true` (with `/tmp` `emptyDir`), `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
- **NetworkPolicy:** Outbound-only (`ingress: []`). Egress allows only `kube-dns` (TCP/UDP `53` in `kube-system`) and public internet TCP `443` (excluding private/CGNAT/link-local CIDRs) for Signal and Discord.

## First-Time Setup on Guaranine

1. **Discord bot setup:** Create an application in the Discord Developer Portal, add a Bot, enable **Message Content Intent**, and invite it to your target server with `View Channels`, `Send Messages`, `Read Message History`, and (if auto-creating `#tech-bros-2`) `Manage Channels`.
2. **Prepare `.env`:** Copy `.env.example` to `.env` and fill in `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID`, and `SIGNAL_ACCOUNT`.
3. **Apply namespace, PVC, and NetworkPolicy, then load the Secret:**
   ```bash
   kubectl apply -k k8s/
   kubectl -n signal-bridge create secret generic signal-bridge-env \
     --from-env-file=.env --dry-run=client -o yaml | kubectl apply -f -
   ```
4. **Link `signal-cli` as a secondary device (one-time):**
   Scale the deployment to 0, run a temporary restricted pod mounting `signal-data` to generate the `sgnl://linkdevice?...` URI, scan it as a QR code from Signal on your phone (`Settings → Linked Devices`), then scale back to 1:
   ```bash
   kubectl -n signal-bridge scale deploy/signal-bridge --replicas=0
   kubectl -n signal-bridge run signal-link --rm -it --restart=Never \
     --image=ghcr.io/kianbahasadri/signal-bridge:latest \
     --overrides='{"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"runAsGroup":1000,"fsGroup":1000,"fsGroupChangePolicy":"OnRootMismatch","supplementalGroupsPolicy":"Strict","seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"signal-link","image":"ghcr.io/kianbahasadri/signal-bridge:latest","command":["signal-cli","--config","/var/lib/signal-cli","link","-n","signal-bridge"],"stdin":true,"tty":true,"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},"volumeMounts":[{"name":"signal-data","mountPath":"/var/lib/signal-cli"},{"name":"tmp","mountPath":"/tmp"}]}],"volumes":[{"name":"signal-data","persistentVolumeClaim":{"claimName":"signal-data"}},{"name":"tmp","emptyDir":{}}]}}'
   kubectl -n signal-bridge scale deploy/signal-bridge --replicas=1
   ```
   Verify startup with `kubectl -n signal-bridge logs -f deploy/signal-bridge`.

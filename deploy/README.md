# One-Click Cloud & Self-Hosted Deploy (`simbox serve`)

Deploy **`simbox`** to your own cloud account or Linux server in minutes using a single **clean-room, MIT-licensed container image** (`ghcr.io/anshpay/simbox:latest` / `ghcr.io/anshpay/simbox:gpu`) and built-in authenticated web console (`simbox serve`).

> [!WARNING]
> **Check permissions before deploying.** Apple restricts hosting and uploading Xcode, even on a private server. Running Apple SDKs or macOS on non-Apple hardware can put your team's developer membership and app distribution at risk. The matrix below describes technical capabilities only. [Review the restrictions and consequences](../NOTICE.md#apple-licensing-risks).

> [!IMPORTANT]
> **Clean-Room & Legal Boundary:** Neither this repository nor any published `simbox` container image contains, mirrors, or redistributes Apple software (no `Xcode.xip`, `XcodeSystemResources.pkg`, `SimulatorHID`, `CoreSimulatorBridge`, Apple SDKs, Simulator runtimes, `*.usdz`, or macOS IPSWs). Every deployment runs in **your own** cloud account with an empty persistent `/data` volume where you supply your own lawfully obtained Apple tools and remain responsible for complying with Apple's Software License Agreements and your cloud provider's Terms of Service. See [`NOTICE.md`](../NOTICE.md) and [`TRADEMARK.md`](../TRADEMARK.md).

---

## Platform Capability Matrix

Different cloud platforms expose different Linux kernel primitives. `simbox serve` **auto-probes capabilities at boot** (`simbox serve check`) and selects the highest safe mode without crashing or attempting sandbox bypasses:

| Platform | Template | `simbox dev` (Swift / `xtool`) | Zero-VM Apple 27.2 Simulators (`x86sim`) | Full macOS KVM (`simbox vm`) | Recommended Role |
| --- | --- | :---: | :---: | :---: | --- |
| **Fly.io (CPU)** | [`fly/fly.toml`](fly/fly.toml) | Yes | **Yes** (`lavapipe` Vulkan, Firecracker microVM) | No | Best 1-click PaaS (auto-suspends idle) |
| **Fly.io (NVIDIA GPU)** | [`fly/fly.gpu.toml`](fly/fly.gpu.toml) | Yes | **Yes (60 fps hardware Metal)** | No | Best 1-click GPU PaaS |
| **RunPod (GPU Pod)** | [`runpod/template.json`](runpod/template.json) | Yes | **Yes (60 fps hardware Metal)** | No | Best cheap on-demand NVIDIA GPU |
| **Docker / Coolify / Dokploy** | [`docker-compose.yml`](docker-compose.yml) (+ `nvidia`/`amd`/`kvm` overlays) | Yes | **Yes** (CPU, NVIDIA, or AMD `/dev/udmabuf`) | **Yes** (`docker-compose.kvm.yml`) | Best self-hosted 1-click stack |
| **Hetzner / DO / AWS / GCP / Azure VM** | [`cloud-init.yaml`](cloud-init.yaml) | Yes | **Yes** | **Yes** (on KVM / bare-metal) | Full parity (Zero-VM + macOS KVM) |
| **Railway** | [`railway/railway.toml`](railway/railway.toml) | **Yes** | Auto-probed *(seccomp usually blocks Darling namespaces)* | No | Cloud `simbox dev` build box & console |
| **Render** | [`render/render.yaml`](render/render.yaml) | **Yes** | Auto-probed *(seccomp usually blocks Darling namespaces)* | No | Cloud `simbox dev` Blueprint |
| **DigitalOcean App Platform** | [`.do/deploy.template.yaml`](../.do/deploy.template.yaml) · [`digitalocean/app-spec.yaml`](digitalocean/app-spec.yaml) | **Yes** | No *(use `cloud-init.yaml` on a Droplet for simulators)* | No | Cloud `simbox dev` service |

---

## 3-Step User Experience After Clicking Deploy

1. **Deploy the clean-room container** with a persistent volume mounted at `/data` (40–60 GiB recommended) and `SIMBOX_AUTH_TOKEN` set (or `SIMBOX_AUTO_TOKEN=1` to auto-generate a `0o600` token persisted at `/data/simbox/deploy-token`).
2. **Open the web console** (`https://<your-app>` or `http://127.0.0.1:8080`) and unlock with your `SIMBOX_AUTH_TOKEN`:
   - `x86sim` installs & SHA-256-verifies automatically on `/data`.
   - Selected Apple Simulator runtimes (`24B8117` iOS/iPadOS 27.2, `24B91016s` iPhone Duo, `24S118` watchOS 27.2, `24K150` tvOS 27.2) download directly from Apple's public CDN (no Apple ID needed).
   - Supply your own `XcodeSystemResources.pkg` (~100–300 MiB) or `Xcode.xip` once via **browser upload**, **private HTTPS pre-signed URL** (SSRF-hardened), or placing it in `/data/simbox/imports/`.
   - *(Optional)* Click **Bootstrap `simbox dev` (no-xcode)** to compile SwiftUI apps on Linux without `Xcode.xip`.
3. **Create & Boot any simulator** (iPhone 18 Pro / Max / Duo, iPad Pro M5, Watch Ultra 4, Apple TV 4K) and use the live browser stream at `/sim/` with `<300 ms` Freeze/Thaw idle savings.

---

## Quick Launch Commands by Platform

### Fly.io (CPU or NVIDIA L40S GPU)

```bash
# CPU (lavapipe software Vulkan, auto-suspends when idle):
fly launch --config deploy/fly/fly.toml --no-deploy
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Save your SIMBOX_AUTH_TOKEN: %s\n' "$SIMBOX_AUTH_TOKEN"
fly secrets set "SIMBOX_AUTH_TOKEN=${SIMBOX_AUTH_TOKEN}"
fly deploy --config deploy/fly/fly.toml

# Or NVIDIA L40S GPU (60 fps hardware Metal-over-Vulkan):
fly launch --config deploy/fly/fly.gpu.toml --no-deploy
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Save your SIMBOX_AUTH_TOKEN: %s\n' "$SIMBOX_AUTH_TOKEN"
fly secrets set "SIMBOX_AUTH_TOKEN=${SIMBOX_AUTH_TOKEN}"
fly deploy --config deploy/fly/fly.gpu.toml
```

### Docker Compose / Coolify / Dokploy (Any Linux VPS or Workstation)

```bash
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

# CPU (lavapipe — default for Coolify / Dokploy / plain Compose)
docker compose -f deploy/docker-compose.yml up -d

# NVIDIA GPU (requires NVIDIA Container Toolkit)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.nvidia.yml up -d

# AMD GPU (RADV + /dev/udmabuf zero-copy)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.amd.yml up -d

# KVM-capable host (Zero-VM simulators + macOS KVM)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.kvm.yml up -d
```

### Railway

1. Create a new project from `https://github.com/anshpay/simbox` (set `RAILWAY_CONFIG_FILE=deploy/railway/railway.toml`).
2. Attach a persistent Volume mounted at `/data`.
3. Set `SIMBOX_AUTH_TOKEN` (use Railway's `${{secret()}}` generator) and optionally `SIMBOX_DEV_MODE=no-xcode`.

### Render

Use [`deploy/render/render.yaml`](render/render.yaml) as a Render Blueprint (`SIMBOX_AUTH_TOKEN` is auto-generated and a 40 GB `/data` disk is attached automatically).

### RunPod (Hardware NVIDIA GPU)

Import [`deploy/runpod/template.json`](runpod/template.json) as a RunPod template (uses `ghcr.io/anshpay/simbox:gpu`, 60 GB volume at `/data`, HTTP port `8080`). Set `SIMBOX_AUTH_TOKEN` before launching, or read the generated `0o600` token from `/data/simbox/deploy-token` via RunPod SSH/web terminal.

### Hetzner / DigitalOcean Droplet / AWS EC2 / GCP GCE / Azure VM

Pass [`deploy/cloud-init.yaml`](cloud-init.yaml) as **User Data** when creating an Ubuntu 24.04 `x86_64` VM (8+ GiB RAM, 60+ GiB SSD). Port `8080` binds to `127.0.0.1` by default — connect safely via SSH port forwarding (`ssh -L 8080:127.0.0.1:8080 ubuntu@<VM_IP>`) or place Tailscale / Caddy TLS in front.

---

## Environment Variables Reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` / `SIMBOX_PORT` | `8080` | Gateway HTTP port (`$PORT` takes precedence for PaaS compatibility). |
| `SIMBOX_LISTEN_HOST` | `127.0.0.1` (`0.0.0.0` if `PORT` set) | Bind address. Non-loopback binds **fail closed** without auth. |
| `SIMBOX_AUTH_TOKEN` | *(required on non-loopback)* | Bearer / login token (min 12 chars, no whitespace/control chars). |
| `SIMBOX_AUTO_TOKEN` | `0` | Set `1` to persist a random `0o600` token at `$SIMBOX_HOME/deploy-token` (never printed to logs). |
| `SIMBOX_TRUSTED_PROXIES` | *(unset)* | Comma-separated trusted proxy IPs/CIDRs (e.g. `127.0.0.1,::1`) for per-client rate limiting behind Caddy/Nginx. |
| `SIMBOX_UPSTREAM_PORT` | `8081` | Loopback-only port for `x86sim serve` (never exposed directly). |
| `SIMBOX_AUTO_BOOTSTRAP` | `0` (`1` in Docker image) | Run non-blocking first-boot engine/runtime/BYO bootstrap on startup. |
| `SIMBOX_AUTO_INSTALL_ENGINE` | `1` | Install SHA-256-verified `x86sim` during bootstrap if absent. |
| `SIMBOX_AUTO_FETCH_RUNTIME` | *(unset)* | Runtime build ID to auto-fetch from Apple CDN (e.g. `24B8117`). |
| `SIMBOX_DEV_MODE` | *(unset)* | Set `no-xcode` to auto-bootstrap `simbox dev` Swift/`xtool` toolchain. |
| `SIMBOX_XCODE_URL` | *(unset)* | Optional private `https://` pre-signed URL to your `.pkg`/`.xip` (SSRF-validated). |
| `SIMBOX_MAX_UPLOAD_MB` | `640` | Max BYO archive upload/download size in MiB (up to `16384` for full `.xip`). |
| `SIMBOX_GPU` | `auto` | GPU selector (`auto`, `cpu`, or device index). |

---

## Security Model

- **Fail-closed authentication:** Non-loopback binds refuse to start without `SIMBOX_AUTH_TOKEN` or `SIMBOX_AUTO_TOKEN=1` (unless `--allow-unauthenticated` is explicitly passed on a trusted private network).
- **HttpOnly + SameSite=Strict sessions + CSRF header:** Browser logins exchange `SIMBOX_AUTH_TOKEN` (verified with `hmac.compare_digest` and rate-limited) for an ephemeral random session cookie; API mutations require `Authorization: Bearer` or `X-Simbox-Request: 1`.
- **SSRF & DNS-rebinding protection:** `SIMBOX_XCODE_URL` and console URL imports allow only `https://`, reject embedded credentials and private/loopback/link-local/cloud-metadata IPs (`169.254.169.254`, `10/8`, `127/8`, `fc00::/7`, etc.), pin the validated IP on TLS connect with SNI verification, and re-validate every HTTP redirect hop.
- **Loopback-only simulator proxy:** `/sim/*` proxies strictly to `127.0.0.1:$SIMBOX_UPSTREAM_PORT`, stripping `Authorization`, `Cookie`, and hop-by-hop headers.

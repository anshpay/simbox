# Cloud and self-hosted deployment

**Cloud deployment is in early testing. [Feedback welcome](https://github.com/anshpay/simbox/issues/new?template=deployment.yml)** — tell us what worked, where you got stuck, and which provider you tried (leave out tokens and logs).

> [!WARNING]
> **Check licensing before deploying.** Apple restricts hosting and uploading Xcode, even on a private server. Running Apple SDKs or macOS on non-Apple hardware can put your team's developer membership and app distribution at risk. This page covers technical capabilities only. [Read the restrictions and risks](../NOTICE.md#apple-licensing-risks).

The GHCR console images run on Linux `amd64` and `arm64` (local `x86Sim` simulators require `x86_64`). Both images start the authenticated console cleanly without downloading engines or Apple software — and include `simbox-v2` for native verification alongside the Python CLI. Check compute and disk pricing before launching, and delete test services and unused volumes when you are done.

**Deploying with an AI agent?** [Copy the setup prompt](../README.md#deploy-with-an-ai-agent) or point your agent to [`deploy/AGENT_SETUP.md`](AGENT_SETUP.md).

## What has been tested

| Deployment | Verified so far | Not yet verified |
| --- | --- | --- |
| CPU & GPU GHCR images | Local browser tests in restricted 512 MiB containers | Hardware GPU acceleration, builds, and simulator boot |
| Docker Compose, Coolify, Dokploy | Compose config checks (CPU, AMD, NVIDIA, KVM overlays) | Live host device passthrough and dashboard integration |
| Ubuntu 24.04 VMs (Hetzner, DO, AWS, GCP, Azure) | `cloud-init` schema and embedded Compose checks | Live VM provisioning, networking, and nested KVM |
| Render | [Blueprint schema](https://render.com/docs/blueprint-spec) | Live service, disk, and proxy |
| Fly.io, RunPod, DigitalOcean App Platform | Local template config checks | Live provisioning, region capacity, and persistence |
| Railway | Maintainer verified on Hobby (2026-12-12, Simbox 0.1.1): HTTPS, login/logout, and volume persistence | Dev builds untested; tested host blocked local simulator boot |

All provider templates are **experimental**. Every PR runs `cloud-compatibility`, and CI repeats container smoke tests weekly. Only mark a provider **verified** with a dated report naming the Simbox version, provider, plan, and observed result.

## First sign-in

1. Set a strong random `SIMBOX_AUTH_TOKEN` in your provider's secret manager (or read the auto-generated token as described below), then open the HTTPS URL or local SSH tunnel.
2. Open **Host Capabilities** and confirm `/data` persists across redeploys (plan for 40–60 GiB if installing simulator runtimes; the console cannot verify your host's retention policy).
3. Install the simulator engine only when ready. If the host reports `dev-only`, local simulator boot is unavailable — pair a [remote worker](#remote-worker) instead.

`/healthz` checks that the web gateway is up. Authenticated `/api/status` reports simulator readiness separately under `simulator` (`ready` means engine preflight passed; only a real boot verifies a device).

Want to share feedback? Open **Review deployment report** in the console or run `simbox serve check --export-report` inside the deployment, inspect the JSON first, and paste it manually (nothing is sent automatically).

## Remote worker

Use a remote worker when your cloud console (like Railway) reports `dev-only` and cannot boot simulators locally. Your own Linux machine connects *outbound* over HTTPS — no inbound firewall ports needed.

1. **Prepare your Linux worker:** On an authorized `x86_64` Linux machine you control, install the same Simbox version as the console, finish [native setup](../docs/getting-started.md), and verify `simbox serve check` and `simbox native status` pass as the worker user.
2. **Pair it:** Sign in to the console over HTTPS and click **Pair worker**. On your Linux host, run the shown command (for example, `simbox serve worker --pair https://your-console.example`) and type the 5-minute one-time code privately at the prompt. Never pass your console login token here.
3. **Boot and control:** Keep the worker running until it shows **Online**. Pick an existing device (or create one), click **Boot on worker**, then open **Live view** to tap, press **Home**, or **Freeze / Thaw on worker** (freeze needs working cgroups).
4. **Reconnect or revoke:** Press `Ctrl+C` to disconnect, and run `simbox serve worker` again to resume (transient drops retry automatically; allow ~15s for offline detection). Click **Revoke access** in the console to cancel a code or unpair a worker. Revoking blocks new commands without stopping already-running simulators on the worker.

**Security & limits:**
- Use a trusted console and a dedicated worker user account — anyone signed in to the console can view and control that account's simulators.
- Outbound HTTPS only (plain HTTP is allowed strictly on literal loopback). No remote shell, file upload, engine install, or arbitrary HTTP proxy is exposed by the worker.
- Run one console replica and one worker process, keep the console's `SIMBOX_HOME` persistent, and keep the worker's `SIMBOX_HOME/worker.json` private.
- Reverse proxies must forward `Authorization` headers, 4-second long polls, and uploads up to 9 MiB. Live view streams PNG frames up to 6 MiB each.
- Status lists up to 64 devices with valid native names (1–64 ASCII letters, digits, `.`, `_`, or `-`, starting with a letter/digit, no `..`).
- This path is verified with synthetic simulators in Chromium; real remote Apple runtimes remain unverified.

## Self-hosted

### Coolify

Use the [restricted Coolify template](coolify/README.md) for a CPU-only console behind Coolify's HTTPS proxy with persistent storage and outbound worker support (no extra host privileges needed).

### Docker Compose, Coolify and Dokploy

From a local checkout, pick the overlay matching your hardware. The base Compose file binds to loopback and requests extra mount privileges for Darling — review those permissions before using it on a shared host, and place it behind an HTTPS proxy for remote access:

```bash
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

# CPU (lavapipe — default for Coolify / Dokploy / plain Compose)
docker compose -f deploy/docker-compose.yml up -d

# NVIDIA GPU (requires NVIDIA Container Toolkit)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.nvidia.yml up -d

# AMD GPU (RADV + /dev/udmabuf zero-copy)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.amd.yml up -d

# KVM host (zero-VM simulators + macOS KVM)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.kvm.yml up -d
```

Open `http://127.0.0.1:8080` and sign in with your token. If you started Compose without setting `SIMBOX_AUTH_TOKEN`, read the generated token privately with:

```bash
docker compose -f deploy/docker-compose.yml exec simbox cat /data/simbox/deploy-token
```

### Ubuntu cloud-init

Pass [`cloud-init.yaml`](cloud-init.yaml) as user data on an `amd64` Ubuntu 24.04 VM (at least 8 GiB RAM and 60 GiB disk). When setup finishes, read the token on the host with `sudo cat /var/lib/simbox/simbox/deploy-token`, tunnel locally with `ssh -L 8080:127.0.0.1:8080 ubuntu@<VM_IP>`, and open `http://127.0.0.1:8080`.

## Other providers

### Render

[Deploy the Blueprint](https://render.com/deploy?repo=https://github.com/anshpay/simbox). [`render.yaml`](../render.yaml) creates a paid service with a 40 GB disk (auto-redeploy off). Copy `SIMBOX_AUTH_TOKEN` from the service's environment settings.

### DigitalOcean App Platform

[Launch a temporary console](https://cloud.digitalocean.com/apps/new?repo=https://github.com/anshpay/simbox/tree/main). Set `SIMBOX_AUTH_TOKEN` before deploying. [Local storage is ephemeral](https://docs.digitalocean.com/products/app-platform/how-to/store-data/) — use a Droplet with `cloud-init` if you need persistent data.

### Railway

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new/template/p0lBDz)

1. Review [Railway pricing](https://docs.railway.com/pricing) first. The template launches one CPU service (`ghcr.io/anshpay/simbox:latest`), an HTTPS domain, and a `/data` volume (check volume size before downloading large runtimes).
2. Keep the auto-generated `SIMBOX_AUTH_TOKEN` (`${{secret(64)}}`). Once deployed, copy it privately from **Simbox → Variables** and unlock your console domain.
3. Check **Host Capabilities** — our Hobby test reported `dev-only`, so pair a [remote worker](#remote-worker) for simulators.
4. When done testing, delete the entire test project and confirm its volume is removed (stopping compute alone can still bill for storage).

The [legacy Railway files](railway/) are separate from the template ([Railway deprecated Config as Code](https://docs.railway.com/config-as-code)). For a single-service nonroot trial (ephemeral disk, simulator boot unverified), see [`deploy/railway/README.md`](railway/README.md).

### Fly.io

Pick [CPU](fly/fly.toml) or [GPU](fly/fly.gpu.toml), change the example app name to something unique, and deploy:

```bash
config=deploy/fly/fly.toml
fly launch --config "$config" --no-deploy
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
fly secrets set --config "$config" --stage "SIMBOX_AUTH_TOKEN=$SIMBOX_AUTH_TOKEN"
fly deploy --config "$config"
```

### RunPod

Use [`deploy/runpod/template.json`](runpod/template.json) as a guide: select `ghcr.io/anshpay/simbox:gpu`, mount a 60 GB volume at `/data`, expose HTTP port `8080`, set `SIMBOX_AUTH_TOKEN`, and open the HTTP proxy.

## Environment variables

| Variable | Default | What it does |
| --- | --- | --- |
| `PORT` / `SIMBOX_PORT` | `8080` | HTTP port (`$PORT` wins on PaaS hosts). |
| `SIMBOX_LISTEN_HOST` | `127.0.0.1` (`0.0.0.0` if `PORT` set) | Bind address. Non-loopback binds refuse to start without auth. |
| `SIMBOX_AUTH_TOKEN` | *(required off-loopback)* | Login / Bearer token (min 12 chars, no whitespace or control chars). |
| `SIMBOX_AUTO_TOKEN` | `0` | Set `1` to generate a `0o600` token at `$SIMBOX_HOME/deploy-token` (never logged). |
| `SIMBOX_TRUSTED_PROXIES` | *(unset)* | Comma-separated proxy IPs/CIDRs (e.g. `127.0.0.1,::1`) for rate limiting behind Caddy/Nginx. |
| `SIMBOX_UPSTREAM_PORT` | `8081` | Loopback port for `x86sim serve` (defaults to `8082` when gateway uses `8081`). |
| `SIMBOX_AUTO_BOOTSTRAP` | `0` | Run non-blocking first-boot engine/runtime setup on startup. |
| `SIMBOX_AUTO_INSTALL_ENGINE` | `1` | Install SHA-256-verified `x86sim` during bootstrap if missing. |
| `SIMBOX_AUTO_FETCH_RUNTIME` | *(unset)* | Apple CDN runtime build ID to auto-fetch (e.g. `24B8117`). |
| `SIMBOX_DEV_MODE` | *(unset)* | With bootstrap enabled, set `no-xcode` to install `simbox dev` Swift/`xtool` tools. |
| `SIMBOX_XCODE_URL` | *(unset)* | Private `https://` pre-signed URL to your `.pkg`/`.xip` (SSRF-validated). |
| `SIMBOX_MAX_UPLOAD_MB` | `640` | Max BYO archive upload/download size in MiB (up to `16384`). |
| `SIMBOX_GPU` | `auto` | GPU selector (`auto`, `cpu`, or device index). |

---

## Security model

- **Fail-closed auth:** Non-loopback binds refuse to start without `SIMBOX_AUTH_TOKEN` or `SIMBOX_AUTO_TOKEN=1` (unless `--allow-unauthenticated` is explicitly passed on a trusted private network).
- **Safe sessions & CSRF protection:** Browser sign-in checks `SIMBOX_AUTH_TOKEN` via `hmac.compare_digest` (rate-limited) and sets an `HttpOnly`, `SameSite=Strict` cookie; API mutations require `Authorization: Bearer` or `X-Simbox-Request: 1`.
- **SSRF & DNS-rebinding defense:** `SIMBOX_XCODE_URL` and console URL imports allow `https://` only, block embedded credentials and private/loopback/link-local/metadata IPs (`169.254.169.254`, `10/8`, `127/8`, `fc00::/7`), pin the validated IP on TLS connect with SNI checks, and re-validate every redirect.
- **Loopback-only simulator proxy:** `/sim/*` proxies strictly to `127.0.0.1:$SIMBOX_UPSTREAM_PORT` and strips `Authorization`, `Cookie`, and hop-by-hop headers.

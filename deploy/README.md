# Cloud and self-hosted deployment

**Cloud deployment is in early testing. [Feedback welcome](https://github.com/anshpay/simbox/issues/new?template=deployment.yml)** — tell us what worked, where you got stuck, and which provider you tried. Please leave out tokens and logs.

> [!WARNING]
> **Check permissions before deploying.** Apple restricts hosting and uploading Xcode, even on a private server. Running Apple SDKs or macOS on non-Apple hardware can put your team's developer membership and app distribution at risk. The matrix below describes technical capabilities only. [Review the restrictions and consequences](../NOTICE.md#apple-licensing-risks).

The CPU and GPU images target Linux amd64. Both start the console without installing the engine or fetching Apple software. Check the provider's compute and storage costs before launch. Delete test services and unused volumes when finished.

**Using an AI agent?** [Copy the setup prompt](../README.md#deploy-with-an-ai-agent) or give your agent the [step-by-step instructions](AGENT_SETUP.md).

## What has been tested?

| Deployment | Evidence | What remains unverified |
| --- | --- | --- |
| CPU and GPU images | Local browser tests in restricted containers with 512 MiB RAM | Hardware acceleration, builds and simulator boot |
| Docker Compose, Coolify, Dokploy | Compose configuration checks, including AMD, NVIDIA and KVM overlays | Device access and dashboard integration |
| Ubuntu 24.04 VMs on Hetzner, DigitalOcean, AWS, GCP or Azure | cloud-init schema and embedded Compose checks | VM provisioning, networking and nested virtualization |
| Render | [Blueprint schema](https://render.com/docs/blueprint-spec) | Live service, disk and proxy |
| Fly.io, RunPod, DigitalOcean App Platform | Local checks of template settings | Live provisioning, region capacity and persistence |
| Railway | Maintainer verified on Hobby, 2026-12-12, Simbox 0.1.1. HTTPS, sign-in, sign-out and storage across redeploys passed. | Developer builds untested. The tested host blocked local simulator boot. |

All provider integrations are **experimental**. The required `cloud-compatibility` check runs on every pull request to `main`. CI also repeats these tests weekly. Mark a workload **community verified** or **maintainer verified** only with a dated report that names the version, provider, plan and successful action. Record known incompatibilities alongside the affected workload.

## First sign-in

1. Use a unique random `SIMBOX_AUTH_TOKEN` stored in your provider's secrets, or follow the token instructions below. Open the HTTPS service URL or a local tunnel.
2. Check **Host Capabilities** and confirm that your provider keeps `/data` across redeploys. Allow 40–60 GiB for simulator setup. The console cannot verify your provider's retention policy.
3. Install the engine only when you are ready. On a compatible host, select a runtime and supply your own permitted simulator parts. In `dev-only` mode, local simulator controls are unavailable. Developer builds still require a working toolchain.

`/healthz` checks the gateway. The authenticated `/api/status` response reports simulator readiness separately in `simulator`. A value of `ready` means the engine's preflight checks passed. Only a successful boot verifies a particular device.

To share results, open **Review deployment report** in the console or run `simbox serve check --export-report` inside the deployment. The CLI reports host capabilities only. The console adds simulator status. Review the JSON before posting. Nothing is submitted automatically.

## Remote worker

Use this when the console runs on Railway or another host that cannot boot a local simulator. Local setup, reports and controls continue to describe the console host. The separate **Remote worker** panel shows the worker's devices. You can leave it unpaired.

1. On a Linux x86_64 host you control, install the same Simbox checkout as the console. Follow [native setup](../README.md#2-boot-your-first-zero-vm-apple-272-simulator-x86_64-linux) using only assets and hardware you're authorized to use. Run `simbox serve check` and `simbox native status` as the worker user. Resolve blocked namespaces, missing runtimes or simulator parts on that machine first. Use a different compatible host if the checks fail.
2. Sign in over HTTPS. Choose **Pair worker**. On the worker, run the command shown, for example `simbox serve worker --pair https://your-console.example`. Enter the displayed code at the private prompt. It expires in five minutes and works once. Never use your console login token here.
3. Keep the process running. Wait for **Online**, then select an existing device or choose **New device**, a name and a preset. Click **Boot on worker**. Wait for the task to succeed and select the new device if needed. Click **Live view** and tap the image. **Home**, **Freeze on worker** and **Thaw on worker** use the selected device. Freeze requires working cgroup support.
4. Stop viewing to save bandwidth. Ctrl+C disconnects the worker. Run `simbox serve worker` as the same user to resume. Network interruptions trigger automatic retries. Allow about 15 seconds for offline detection. After a timeout, check the device state before retrying a command.
5. Choose **Revoke access** to cancel a code or remove a worker before replacing it. This stops further access. Already dispatched tasks and running simulators can continue on the worker. Stop them there if needed. If pairing was interrupted or storage was lost, revoke any remaining registration and pair again.

Use a trusted console and dedicated worker account. Everyone with console access can control that account's simulators. The console sees device names, status, inputs and screenshots. Avoid sensitive content. The worker sends outbound HTTP requests over TLS and opens no listening port. Plain HTTP is limited to literal loopback addresses for local use. No remote shell, file upload, engine installation or general HTTP forwarding is provided by the worker.

Run one console replica and one worker process. Keep the console's `SIMBOX_HOME` persistent for its registration digest and protect the worker's private `SIMBOX_HOME/worker.json`. A reverse proxy must pass Authorization headers and allow four-second long polls and uploads up to 9 MiB. Live view requests successive PNG snapshots (6 MiB each maximum). Speed depends on capture time, latency and bandwidth. Device status lists up to 64 devices with valid native names. Use 1–64 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit. Avoid consecutive dots. Other names are omitted. This path is tested with synthetic simulators in Chromium. A real remote Apple runtime and provider-specific worker connectivity remain unverified.

## Self-hosted

### Coolify

Use the [restricted Coolify template](coolify/README.md) for a CPU-only console behind the HTTPS proxy. It keeps console state on a named volume and supports outbound workers without granting host devices or extra capabilities.

### Docker Compose, Coolify and Dokploy

From a checkout, choose one command below. The base configuration publishes on loopback and requests extra mount privileges for Darling. Review those permissions before deploying on a shared host. Configure your platform's HTTPS proxy to reach container port 8080.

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

Open http://127.0.0.1:8080 on the host. Use the generated environment value to sign in. If you launched Compose without setting a token, retrieve the generated one privately with `docker compose -f deploy/docker-compose.yml exec simbox cat /data/simbox/deploy-token`.

### Ubuntu cloud-init

Supply [cloud-init.yaml](cloud-init.yaml) as user data for an amd64 Ubuntu 24.04 VM with at least 8 GiB RAM and 60 GiB storage. Once cloud-init finishes, read the token with `sudo cat /var/lib/simbox/simbox/deploy-token` on the host. Tunnel with `ssh -L 8080:127.0.0.1:8080 ubuntu@<VM_IP>` using the image's login name. Open http://127.0.0.1:8080 locally.

## Other providers

### Render

[Deploy the Blueprint](https://render.com/deploy?repo=https://github.com/anshpay/simbox). The [configuration](../render.yaml) requests a paid service and 40 GB disk. Retrieve `SIMBOX_AUTH_TOKEN` from the service environment. Automatic redeploys are off.

### DigitalOcean App Platform

[Launch a temporary console](https://cloud.digitalocean.com/apps/new?repo=https://github.com/anshpay/simbox/tree/main). Set the required secret `SIMBOX_AUTH_TOKEN` before confirming. [Local storage is ephemeral](https://docs.digitalocean.com/products/app-platform/how-to/store-data/). Use a Droplet with cloud-init for persistent data.

### Railway

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new/template/p0lBDz)

1. Open the template and review [Railway pricing](https://docs.railway.com/pricing) before confirming. It creates one CPU service from `ghcr.io/anshpay/simbox:latest`, a public HTTPS domain and a persistent volume mounted at `/data`. The initial disk can be small. Check its size before installing anything.
2. Leave the generated `SIMBOX_AUTH_TOKEN` in place. Once deployment succeeds, open **Simbox → Variables** and privately copy the token. Open the service domain and use it to unlock the console.
3. Check **Host Capabilities**. Our test reported `dev-only`. The template starts the console without downloading the engine or Apple runtimes. A successful health check does not mean a simulator can run.
4. To end a trial, back up anything you need, then delete the dedicated test project and confirm that its service and volume are gone. Stopping compute alone can leave storage charges.

The template uses the image's default port 8080 and checks `/healthz`. It generates a fresh token for each new project with `${{secret(64)}}`. The [legacy service files](railway/) are separate from this template. [Railway has deprecated Config as Code](https://docs.railway.com/config-as-code).

For a single-service experiment without a paired worker, see the [Railway nonroot profile](railway/README.md). It uses ephemeral storage and requires an engine check. A Railway simulator boot remains unverified.

### Fly.io

Choose [CPU](fly/fly.toml) or [GPU](fly/fly.gpu.toml), check regional availability and replace the example app name with a unique one. Use the same configuration file throughout.

```bash
config=deploy/fly/fly.toml
fly launch --config "$config" --no-deploy
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
fly secrets set --config "$config" --stage "SIMBOX_AUTH_TOKEN=$SIMBOX_AUTH_TOKEN"
fly deploy --config "$config"
```

### RunPod

Use the [Pod settings](runpod/template.json) as a reference. Choose `ghcr.io/anshpay/simbox:gpu`, mount a 60 GB volume at `/data`, expose HTTP port 8080 and set `SIMBOX_AUTH_TOKEN` before starting. Open the HTTP proxy and check capabilities.

## Environment Variables Reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` / `SIMBOX_PORT` | `8080` | Gateway HTTP port (`$PORT` takes precedence for PaaS compatibility). |
| `SIMBOX_LISTEN_HOST` | `127.0.0.1` (`0.0.0.0` if `PORT` set) | Bind address. Non-loopback binds **fail closed** without auth. |
| `SIMBOX_AUTH_TOKEN` | *(required on non-loopback)* | Bearer / login token (min 12 chars, no whitespace/control chars). |
| `SIMBOX_AUTO_TOKEN` | `0` | Set `1` to persist a random `0o600` token at `$SIMBOX_HOME/deploy-token` (never printed to logs). |
| `SIMBOX_TRUSTED_PROXIES` | *(unset)* | Comma-separated trusted proxy IPs/CIDRs (e.g. `127.0.0.1,::1`) for per-client rate limiting behind Caddy/Nginx. |
| `SIMBOX_UPSTREAM_PORT` | `8081` | Loopback port for `x86sim serve`. Defaults to 8082 when the gateway uses 8081. |
| `SIMBOX_AUTO_BOOTSTRAP` | `0` | Run non-blocking first-boot engine/runtime/BYO bootstrap on startup. |
| `SIMBOX_AUTO_INSTALL_ENGINE` | `1` | Install SHA-256-verified `x86sim` during bootstrap if absent. |
| `SIMBOX_AUTO_FETCH_RUNTIME` | *(unset)* | Runtime build ID to auto-fetch from Apple CDN (e.g. `24B8117`). |
| `SIMBOX_DEV_MODE` | *(unset)* | With bootstrap enabled, set `no-xcode` to install `simbox dev` Swift/`xtool` toolchain. |
| `SIMBOX_XCODE_URL` | *(unset)* | Optional private `https://` pre-signed URL to your `.pkg`/`.xip` (SSRF-validated). |
| `SIMBOX_MAX_UPLOAD_MB` | `640` | Max BYO archive upload/download size in MiB (up to `16384` for full `.xip`). |
| `SIMBOX_GPU` | `auto` | GPU selector (`auto`, `cpu`, or device index). |

---

## Security Model

- **Fail-closed authentication:** Non-loopback binds refuse to start without `SIMBOX_AUTH_TOKEN` or `SIMBOX_AUTO_TOKEN=1` (unless `--allow-unauthenticated` is explicitly passed on a trusted private network).
- **HttpOnly + SameSite=Strict sessions + CSRF header:** Browser logins exchange `SIMBOX_AUTH_TOKEN` (verified with `hmac.compare_digest` and rate-limited) for an ephemeral random session cookie; API mutations require `Authorization: Bearer` or `X-Simbox-Request: 1`.
- **SSRF & DNS-rebinding protection:** `SIMBOX_XCODE_URL` and console URL imports allow only `https://`, reject embedded credentials and private/loopback/link-local/cloud-metadata IPs (`169.254.169.254`, `10/8`, `127/8`, `fc00::/7`, etc.), pin the validated IP on TLS connect with SNI verification, and re-validate every HTTP redirect hop.
- **Loopback-only simulator proxy:** `/sim/*` proxies strictly to `127.0.0.1:$SIMBOX_UPSTREAM_PORT`, stripping `Authorization`, `Cookie`, and hop-by-hop headers.

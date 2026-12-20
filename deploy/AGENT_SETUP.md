# Agent guide: Deploy the Simbox web console

Follow this checklist whenever a user asks you to deploy Simbox or host its web console. Cloud deployment is in early testing. Read the [deployment guide](https://github.com/anshpay/simbox/blob/main/deploy/README.md) and [Apple hosting restrictions](https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks) first. If you have a local repo checkout, use its matching files and templates.

## 1. Confirm the goal and host first

1. Match the user's goal, provider, budget, and existing machines. Ask only for missing decisions that actually change the setup (for example: console trial vs. persistent dev box vs. booting simulators).
2. Check for an existing deployment before creating a new one. Prefer an authorized Linux `amd64` host with Docker if the user already has one.
   - **Railway:** Use the [hosted template](https://railway.com/new/template/p0lBDz) (generated token + `/data` volume). Expect console access only until host checks pass.
   - **Render:** Paid service + 40 GB disk.
   - **DigitalOcean App Platform:** Ephemeral storage — temporary console only.
   - **Other providers:** Follow the matching section in `deploy/README.md`.
3. **Ask before spending money or exposing public endpoints:** Clearly explain compute/storage costs, who can reach the URL, and any hardware/permission limits *before* provisioning.

For a quick console-only trial on an existing Docker host (verify the container name, volume, and port `8080` are free first):

```bash
docker run -d --name simbox -p 127.0.0.1:8080:8080 \
  -v simbox-data:/data -e SIMBOX_AUTO_TOKEN=1 \
  ghcr.io/anshpay/simbox:latest
```

Have the user read the generated token privately in their own terminal with `docker exec simbox cat /data/simbox/deploy-token` — **never run that command inside a shared chat transcript**. Connect via `http://127.0.0.1:8080` locally or over an SSH tunnel. (If switching to Docker Compose or `cloud-init.yaml`, explain the extra Darling mount privileges first.)

## 2. Deploy safely and verify

- **Keep auth on and secrets private:** Use a unique random `SIMBOX_AUTH_TOKEN` in the provider's secret manager (or the template's generated token). Never print tokens, join codes, or credentials in chat, logs, files, or reports.
- **Keep data and isolation intact:** Prefer HTTPS or a local tunnel, verify `/data` is persistent when required, and leave automatic downloads off. Never upload Xcode, fetch Apple runtimes, weaken container isolation, or add privileges to bypass a failed check.
- **Verify honestly:** Check `/healthz`, then verify sign-in and inspect **Host Capabilities** (or authenticated `/api/status`). Ask the user to sign in privately if you don't have access. A green `/healthz` only proves the gateway is running — report simulator readiness separately, explain when a host is `dev-only`, and only claim a simulator booted if you actually observed it boot.
- **Handle errors cleanly:** Report the exact failing step and smallest fix. Check for resources still accruing charges. Never wipe existing data or spin up a second paid deployment as a retry without approval.

## 3. When local simulator boot is unavailable

- Suggest the [remote worker flow](README.md#remote-worker) using an authorized `x86_64` Linux machine the user controls. Confirm the console shows **Pair worker** and the worker supports `simbox serve worker --help`. Keep one console replica with persistent storage, and don't provision new machines or relax isolation without permission.
- Run `simbox serve check` and `simbox native status` on the worker first. Remind the user that anyone signed into the console can view and control that worker's simulators.
- Have the user enter the 5-minute pairing code privately at the interactive prompt from `simbox serve worker --pair https://their-console.example` — never place the code in chat, CLI args, or logs. No inbound ports are needed on the worker.
- Verify **Remote worker** separately from **Host Capabilities**. With permission, boot a device, confirm live frames update, and test one control. Always distinguish synthetic tests from real boots, and explain auto-reconnect, `simbox serve worker` to resume, and **Revoke access** to unpair (disconnecting does not stop running simulators or cloud billing).

## 4. Hand off clearly

Give the user:
- The console URL or SSH tunnel command and where to retrieve their sign-in token privately.
- What was verified vs. what remains untested.
- Storage persistence, ongoing compute/disk costs, and exact steps to stop all charges (including separately billed disks).
- A link to share optional [deployment feedback](https://github.com/anshpay/simbox/issues/new?template=deployment.yml) (using the console report or `simbox serve check --export-report` — never submit anything automatically).

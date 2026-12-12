# One Railway service, no paired worker

**Experimental. No Apple simulator boot has been verified on Railway.** The standard
Hobby template ran the console in `dev-only` mode. It used the image's default
user and a small persistent volume. This experiment changes both choices.

[x86sim's container guide](https://github.com/x86sim/x86sim/blob/v0.12.9/docs/USAGE.md#nixos-and-containers)
describes an ordinary-user Darling mode that copies the system into each
device prefix. It doesn't need Linux namespaces, KVM or a hardware GPU.
The engine selects the mode. Simbox requires explicit confirmation from
`x86sim check` before offering local setup on a namespace-blocked host.

## Before spending money

- Review [Apple's terms and the hosting restrictions](../../NOTICE.md#apple-licensing-risks).
  Apple's standard terms don't grant permission to run these components on
  Linux. Railway [restricts virtual desktops](https://docs.railway.com/platform/trust-and-safety).
  Confirm permission for the intended interactive workload before hosting it.
  The engine check needs no Xcode, Apple account or Apple runtime.
- [x86sim recommends](https://github.com/x86sim/x86sim/blob/v0.12.9/README.md#requirements)
  16 GB RAM, with an 8 GB minimum and 45 GB free for iOS setup. Check the
  **single replica** limit. Start with one device. CPU rendering competes with
  translation, unpacking and cache generation. No Railway frame rate or boot
  latency has been measured.
- [Railway Hobby](https://docs.railway.com/pricing/plans) has a 5 GB volume.
  This profile uses [ephemeral storage](https://docs.railway.com/deployments/reference)
  instead (100 GB on paid plans). **Redeploying loses setup, devices and data.**
  Running out of space can trigger a redeploy. Don't apply this profile to a
  service with existing data or a paired worker.
- At the published container rates, sustained use of 4 vCPUs and 8 GB costs
  about $0.22 per hour in compute, plus $0.05 per GB of egress. This example
  excludes plan fees, credits and storage. It isn't a spending cap. An hour
  of streaming at an average 5 Mbit/s would add about $0.11.

## Check one disposable service

1. With approval for costs and exposure, build this revision's root Dockerfile
   as one Railway service. Use the default command and one replica. Leave
   `/data` unmounted. The published template and the legacy JSON/TOML files
   don't select this profile.
2. Paste [nonroot.env](nonroot.env) into the service's raw variable editor.
   [RAILWAY_RUN_UID](https://docs.railway.com/variables/reference) selects the
   Ubuntu image user. Set a separate, unique random `SIMBOX_AUTH_TOKEN` in
   Railway's secrets. Keep automatic setup off. Expose only the gateway via
   HTTPS and use `/healthz` for liveness.
3. Sign in. Leave **Remote worker** unpaired. Choose **Install x86sim Engine**.
   The authenticated **Host Capabilities** report now includes the engine
   check. The CLI `simbox serve check` and `/healthz` only describe the
   underlying host and can still say `dev-only`.
4. Check `id -u`, `df -h "$X86SIM_DATA"`, `simbox serve check` and
   `simbox native status` **inside the running service**. Expect UID 1000.
   If namespaces are blocked, look for Darling nonroot mode and no failing
   host checks. Missing Apple parts and runtimes are expected at this stage.
   Stop on a host failure. Keep provider isolation and all boot checks intact.
5. Only with separate authorization for the software and hosting, complete
   runtime and Xcode setup in the console. Select a matching device, choose
   **Create & Boot**, then verify changing frames and a tap that opens a
   different screen in the local view. Record the build, device and timing.
   A green health check or `ready` alone proves none of these.
6. Delete the disposable service when finished and check Railway usage and
   remaining resources. Closing the browser doesn't stop billing.

## Reproduce the engine check locally

On x86-64 Linux with Docker, from the repository root, run the following
without mounting any local simulator data. This downloads only the verified
open-source engine into a temporary container.

```bash
docker build --target runtime -t simbox-nonroot .
docker run --rm --user 1000 --cap-drop ALL --security-opt no-new-privileges \
  --env-file deploy/railway/nonroot.env simbox-nonroot sh -ec '
    simbox serve check
    simbox engine install --backend x86sim --tag v0.12.9
    simbox native status
  '
```

In local Podman tests with all capabilities dropped, no network during the
check, and `unshare` denied, SHA-256-verified x86sim 0.12.9 and 0.13.2
confirmed Darling nonroot mode. The original image lacked `ip`. With
`iproute2` installed, disk space was the remaining host failure (about
6 GiB free). Apple parts and runtimes were absent. This reproduces a
restricted environment, not Railway's exact runtime.

[Railway Sandbox VMs](https://docs.railway.com/sandboxes) can also boot an OCI
image. They have a separate lifecycle and pricing, an 8 GB Hobby memory
ceiling and idle destruction. Confirm writable disk capacity and engine
checks there before considering that route. A Linux guest under software
emulation would add another CPU translation layer without addressing
storage, licensing or provider constraints.

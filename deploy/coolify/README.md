# Run the Simbox console on Coolify

Use this experimental template on a Linux amd64 server for a single CPU-only
console. It drops all capabilities, publishes no host port and needs no GPU or
KVM device. Automatic downloads are off. Review the [hosting restrictions](../../NOTICE.md#apple-licensing-risks)
before using Apple software.

## Initialize

1. In Coolify, create a Docker Compose resource and paste [docker-compose.yml](docker-compose.yml).
   Route an HTTPS domain to the `simbox` service on internal port **8080**.
2. Check the resource's environment variables privately. A nonempty Coolify
   `SERVICE_PASSWORD_64` takes precedence. If Coolify does not generate it,
   set `SIMBOX_AUTH_TOKEN` to a unique random secret, such as 32 random bytes
   encoded as hex. Compose refuses to start without either value. Keep the
   chosen secret in your password manager and out of source control and logs.
3. Confirm that `simbox_data` mounts at `/data/simbox` (`SIMBOX_HOME`).
   XDG and x86sim data also live on that volume. Set `SIMBOX_TRUSTED_PROXIES`
   only to the IPs or CIDRs of trusted proxies that sanitize forwarded headers.
   Separate multiple entries with commas. The default trusts no proxy.
   Deploy one replica, check `/healthz` on the HTTPS domain, then sign in with
   the chosen secret. Check **Host Capabilities** separately. A healthy console
   can run in `dev-only` mode without local simulator support.

## Connect an outbound worker (optional)

You can leave the console unpaired. To run workloads elsewhere, install a
matching Simbox version on a trusted host and choose the appropriate flow.
Both use outbound HTTPS and need no inbound worker port.

- **Interactive Linux simulator** — Follow the [remote worker guide](../README.md#remote-worker)
  on a compatible Linux x86_64 host. Choose **Pair worker** in the console,
  run `simbox serve worker --pair https://console.example.org` on the host
  and enter the one-time code privately. Keep the process running. Resume
  with `simbox serve worker`. Console users can control that account's simulators.
- **Mesh workloads** — In a private admin terminal run
  `simbox mesh code --console https://console.example.org --token-env -`
  and enter the console token at the prompt. On a separate Linux GPU/KVM host
  or Mac, run `simbox join https://console.example.org --backend linux-kvm-vm`,
  replacing the backend with `linux-x86sim` or `mac-native` as appropriate.
  Enter the mesh join code at the worker prompt. Resume with `simbox join --resume`.
  Mesh codes and **Pair worker** codes are separate.

Replace the example origin with your own. Keep authorization headers intact
through the proxy and allow four-second long polls and 9 MiB uploads.

## Maintain or remove the console

- **Back up** — Stop the console, identify the actual Coolify-prefixed volume
  mounted at `/data/simbox`, and snapshot or archive its entire contents,
  preserving ownership and permissions. Protect the backup and save the login
  secret separately. Only `SIMBOX_HOME` is on this named volume. Restart the
  service after the snapshot.
- **Upgrade** — Record the current image digest and Compose settings, then
  back up. Pull the new image and redeploy the same resource with its existing
  volume and secret. Verify health, sign-in and worker registrations.
- **Roll back** — Stop the service, pin the previous image as
  `ghcr.io/anshpay/simbox@sha256:<previous-digest>` and redeploy. If state
  needs restoring, preserve the current volume and restore the matching backup
  into a fresh volume before starting. Recheck worker access.
- **Remove** — Revoke worker access, stop worker processes and check for
  running workloads on those hosts. Back up before deleting the Coolify
  resource. Delete remaining volumes only when you no longer need their data.
  Check for ongoing server and storage charges.

## Optional acceleration on self-hosted Linux

If your server and Coolify expose host devices, review the separate
[base Compose stack](../docker-compose.yml) and its [AMD](../docker-compose.amd.yml),
[NVIDIA](../docker-compose.nvidia.yml) and [KVM](../docker-compose.kvm.yml)
overlays. Follow the [base stack instructions](../README.md#docker-compose-coolify-and-dokploy).
That stack requests extra mount privileges and stores the whole `/data` tree.
Do not reuse this template's volume at that different mount point.

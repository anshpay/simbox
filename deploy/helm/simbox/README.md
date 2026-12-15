# Simbox on Kubernetes

This chart runs the CPU console on Linux without privileged pods, host mounts,
or device plugins. It needs Helm 3, kubectl and a StorageClass that supports
ReadWriteOnce volumes, POSIX file locks and fsGroup permissions. The image
contains no Apple software. Use lawfully provisioned workers for execution.

## Install from the repository root

Create a namespace and supply a high-entropy token from your password manager.
The example reads a single line in Bash without putting the token in shell history.
Use 12–512 printable ASCII characters without whitespace.

```bash
kubectl create namespace simbox
read -rs -p 'Console token: ' token
printf '%s' "$token" | kubectl -n simbox create secret generic simbox-auth \
  --from-file=SIMBOX_AUTH_TOKEN=/dev/stdin
unset token
helm upgrade --install simbox deploy/helm/simbox -n simbox \
  --set auth.existingSecret=simbox-auth --wait
kubectl -n simbox port-forward service/simbox 8080:8080
```

Open http://127.0.0.1:8080 and sign in. Set `auth.secretKey` if the existing
Secret uses another key. Restart the Deployment after rotating that Secret.
For development, `--set-file auth.token=/path/to/token` accepts a token file
without a trailing newline. Helm stores this token in release history. Choose
one source. Rendering without authentication fails.

For production, pin `image.tag` to a published immutable version and keep your
nonsecret settings in a values file. The Service defaults to ClusterIP. For
HTTPS, set `ingress.enabled=true`, `ingress.host`, `ingress.tlsSecretName`
and, if needed, `ingress.className`. Provide the TLS Secret and configure your
controller to redirect or reject plaintext requests.

## Pair outbound workers

First expose a trusted HTTPS console origin reachable from the eligible nodes.
Use a Simbox CLI with access to that console. Issue a code **after** the
console is ready. Codes expire after five minutes by default and a console
restart invalidates outstanding codes. This example uses Bash and jq.

```bash
export SIMBOX_CONSOLE_URL=https://console.example.org
set -o pipefail
simbox mesh code --token-env - --node-id simbox-worker-0 --json |
  jq -ej '.code' |
  kubectl -n simbox create secret generic simbox-join-0 \
    --from-file=SIMBOX_JOIN_CODE=/dev/stdin
```

Enter your console token at the prompt. Save these settings as workers.yaml
and adjust the selector for your nodes.

```yaml
worker:
  enabled: true
  consoleUrl: https://console.example.org
  existingJoinCodeSecret: simbox-join-0
  backend: linux-x86sim
  nodeSelector:
    simbox.io/pool: hardware
  tolerations: []
```

```bash
helm upgrade simbox deploy/helm/simbox -n simbox --reuse-values -f workers.yaml --wait
simbox mesh nodes --token-env -
```

Each worker connects outbound with `simbox join`. It saves credentials and its
operation journal on a dedicated claim mounted at /data. Keep the Secret
present for pod startup. The worker uses `--resume` when credentials exist.
If a code expires before enrollment, replace it and restart that worker.
Append Secret names to `worker.additionalJoinCodeSecrets` for more workers,
issuing a separate code for each node ID (`<release>-worker-1`, then
`<release>-worker-2`, etc.). Keep the order stable. Revoke retired identities
and back up claims before shrinking the pool.

Provision backend tools, runtimes, device permissions and enough storage on
each worker before scheduling jobs. Adjust `worker.storageSize` at install.
For GPU or KVM access, install the appropriate node device plugin and add its
resource to `worker.resources.limits`, for example `nvidia.com/gpu: 1` or
`devices.kubevirt.io/kvm: 1`. The plugin injects the device. Without it the
request remains unschedulable. A device alone does not provision a simulator
or VM. Backends requiring broader privileges need a separately managed host.

## Back up, upgrade and roll back

MeshBroker takes an exclusive nonblocking lock on
`$SIMBOX_HOME/mesh/.broker.lock` to protect nodes and operation state.
ReadWriteOnce can still allow several pods on one node. Keep exactly one
console and use Recreate so the old process exits before its replacement
starts. Expect brief downtime. Never attach an autoscaler to the console.

1. Drain jobs and stop workers. Scale the console down with
   `kubectl -n simbox scale deployment/simbox --replicas=0`. Wait for pod
   termination. Snapshot the console and worker PVCs with your storage provider.
   Protect backups and save Secrets separately. The default console claim
   holds 5Gi at /data/simbox. Disabling persistence loses broker state.
2. Restore each Deployment to one replica, starting with the console. Run
   `helm upgrade simbox deploy/helm/simbox -n simbox -f values.yaml --wait`
   with your complete saved settings, including Secret references and workers.
   Check /healthz and worker connectivity.
3. Review `helm history simbox -n simbox` and use
   `helm rollback simbox REVISION -n simbox --wait` for a compatible release.
   Helm does not revert volume data. For incompatible state, stop writers
   and restore matching snapshots before starting the older version.
   Uninstalling or removing a claim from the release can delete its data.

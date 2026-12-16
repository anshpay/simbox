# Standalone Simbox console

Run from the repository root with kubectl, Bash and a default StorageClass
supporting ReadWriteOnce, fsGroup and POSIX locks. Choose a random token in
a password manager (12–512 printable ASCII characters without whitespace).

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml
read -rs -p 'Console token: ' token
printf '%s' "$token" | kubectl -n simbox create secret generic simbox-auth \
  --from-file=SIMBOX_AUTH_TOKEN=/dev/stdin
unset token
kubectl apply -f deploy/kubernetes/
kubectl -n simbox rollout status deployment/simbox
kubectl -n simbox port-forward service/simbox 8080:8080
```

Visit http://127.0.0.1:8080 and sign in. Restart the Deployment after changing
the Secret. The non-root CPU console needs no host devices or privileged access.
Keep one replica and the Recreate strategy. MeshBroker locks its state under
/data/simbox exclusively. Stop the pod and snapshot the 5Gi claim before
upgrades. Deleting the namespace can destroy the data.

XDG and x86sim data use the same claim. If you add an HTTPS proxy, set
`SIMBOX_TRUSTED_PROXIES` in the Deployment to its IPs or CIDRs, separated by
commas. Only trust proxies that sanitize forwarded headers. Leave it empty
for direct connections.

These examples match the [Helm chart](../helm/simbox/README.md) with workers
and ingress disabled. To regenerate the three namespaced resources, run

```bash
out=$(mktemp -d)
helm template simbox deploy/helm/simbox -n simbox \
  --set auth.existingSecret=simbox-auth --output-dir "$out"
cp "$out"/simbox/templates/{deployment,pvc,service}.yaml deploy/kubernetes/
```

#!/usr/bin/env bash
# Exercise the built image with no cloud account, device access, or Apple downloads.
set -euo pipefail
engine=${ENGINE:-docker}
python_bin=${PYTHON:-python}
image=${1:?image required}
volume=$("$engine" volume create)
container=
cleanup() {
  if [[ -n "$container" ]]; then "$engine" rm -f "$container" >/dev/null; fi
  "$engine" volume rm "$volume" >/dev/null
}
trap cleanup EXIT

wait_for_healthz() {
  local url=$1
  local deadline=$((SECONDS + 15))
  while (( SECONDS < deadline )); do
    if curl -fsS --max-time 2 "$url/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  "$engine" logs "$container"
  return 1
}

for port in 8081 9897; do
  container=$("$engine" run -d --cap-drop ALL --memory 512m \
    -e SIMBOX_DEFAULT_DEVICE=iphone18max -e SIMBOX_DEFAULT_PRESET=iphone-18-pro-max \
    -e "PORT=$port" -e SIMBOX_AUTO_TOKEN=1 -e SIMBOX_WORKER_OFFLINE_SECONDS=3 \
    -p "127.0.0.1::$port" -v "$volume:/data" "$image")
  url="http://$("$engine" port "$container" "$port/tcp")"
  wait_for_healthz "$url"
  if [[ "$port" == 8081 ]]; then
    token=$("$engine" exec "$container" cat /data/simbox/deploy-token)
    test -n "$token"
    SIMBOX_AUTH_TOKEN="$token" "$python_bin" .github/scripts/console-smoke.py "$url"
  else
    # The original token must still work after replacing the entire container.
    curl -fsS --max-time 5 -H "Authorization: Bearer $token" "$url/api/status" >/dev/null
  fi
  "$engine" rm -f "$container" >/dev/null
  container=
done

# Railway's nonroot service uses the image user's ephemeral home, without a volume.
profile=deploy/railway/nonroot.env
uid=$(sed -n 's/^RAILWAY_RUN_UID=//p' "$profile")
test "$uid" = 1000
container=$("$engine" run -d --user "$uid" --cap-drop ALL --memory 512m \
  --security-opt no-new-privileges --env-file "$profile" -e SIMBOX_AUTO_TOKEN=1 \
  -p 127.0.0.1::8080 "$image")
url="http://$("$engine" port "$container" 8080/tcp)"
curl -fs --retry 12 --retry-delay 1 --retry-all-errors --max-time 3 \
  "$url/healthz" >/dev/null || { "$engine" logs "$container"; exit 1; }
"$engine" exec -i "$container" sh -eu <<'EOF'
  test "$(id -u)" = "$RAILWAY_RUN_UID"
  command -v ip >/dev/null
  for path in "$SIMBOX_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$X86SIM_DATA" "$X86SIM_DEVICEMODELS"; do
    test -w "$path"
  done
  test -s "$SIMBOX_HOME/deploy-token"
EOF

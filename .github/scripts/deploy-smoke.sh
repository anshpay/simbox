#!/usr/bin/env bash
# Exercise the built image with no cloud account, device access, or Apple downloads.
set -euo pipefail
engine=${ENGINE:-docker}
image=${1:?image required}
volume=$("$engine" volume create)
container=
cleanup() {
  if [[ -n "$container" ]]; then "$engine" rm -f "$container" >/dev/null; fi
  "$engine" volume rm "$volume" >/dev/null
}
trap cleanup EXIT

for port in 8081 9897; do
  container=$("$engine" run -d --cap-drop ALL --memory 512m \
    -e "PORT=$port" -e SIMBOX_AUTO_TOKEN=1 -p "127.0.0.1::$port" \
    -v "$volume:/data" "$image")
  url="http://$("$engine" port "$container" "$port/tcp")"
  curl -fs --retry 12 --retry-delay 1 --retry-all-errors --max-time 3 \
    "$url/healthz" >/dev/null || { "$engine" logs "$container"; exit 1; }
  if [[ "$port" == 8081 ]]; then
    token=$("$engine" exec "$container" cat /data/simbox/deploy-token)
    test -n "$token"
    SIMBOX_AUTH_TOKEN="$token" python .github/scripts/console-smoke.py "$url"
  else
    # The original token must still work after replacing the entire container.
    curl -fsS --max-time 5 -H "Authorization: Bearer $token" "$url/api/status" >/dev/null
  fi
  "$engine" rm -f "$container" >/dev/null
  container=
done

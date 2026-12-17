#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="$(realpath "${TRAEFIK_BIN:?set TRAEFIK_BIN to the verified Traefik binary}")"
runtime="${YAEGI_RUNTIME:-v1}"
case "$runtime" in v1|v2) ;; *) exit 2 ;; esac
dir="$(mktemp -d)"
pids=()
cleanup() {
  status=$?
  if (( status != 0 )); then cat "$dir/traefik.log" >&2 || true; fi
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  rm -rf -- "$dir"
}
trap cleanup EXIT

module="$(cd "$repo" && go list -m)"
plugin="plugins-local/src/$module"
mkdir -p "$dir/$plugin/.assets"
cp "$repo/"{go.mod,.traefik.yml,tailscale-access.go} "$dir/$plugin/"
cp "$repo/.assets/icon.png" "$dir/$plugin/.assets/"

cd "$dir"
python3 - <<'PY' > origin.port &
from http.server import BaseHTTPRequestHandler, HTTPServer
class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if any(h.lower().startswith("tailscale-") for h in self.headers):
            self.send_error(500, "identity header reached upstream")
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"origin-ok")
    def log_message(self, *args):
        pass
with HTTPServer(("127.0.0.1", 0), Origin) as server:
    print(server.server_port, flush=True)
    server.serve_forever()
PY
pids+=("$!")
for _ in {1..50}; do
  if [[ -s origin.port ]]; then break; fi
  sleep 0.1
done
origin_port="$(cat origin.port)"
[[ "$origin_port" =~ ^[0-9]+$ ]]

# A real Traefik process and ports; only the local Tailscale Serve hop is
# represented by a fixture. No real tailnet accounts, credentials or routes.
read -r trusted other < <(python3 - <<'PY'
from socket import socket
with socket() as a, socket() as b:
    a.bind(("127.0.0.1", 0))
    b.bind(("127.0.0.1", 0))
    print(a.getsockname()[1], b.getsockname()[1])
PY
)
cat > static.yml <<YAML
entryPoints:
  serve:
    address: "127.0.0.1:$trusted"
  other:
    asDefault: true
    address: "127.0.0.1:$other"
providers:
  file:
    filename: "$dir/dynamic.yml"
    watch: false
experimental:
  defaultRuntimeVersion: "$runtime"
  localPlugins:
    tailscaleaccess:
      moduleName: "$module"
YAML
cat > dynamic.yml <<YAML
http:
  routers:
    fixture:
      rule: 'Host(\`fixture.example.test\`)'
      entryPoints: [serve, other]
      middlewares: [tailnet]
      service: origin
    existing:
      rule: 'Host(\`existing.example.test\`)'
      service: origin
    invalid:
      rule: 'Host(\`invalid.example.test\`)'
      entryPoints: [serve]
      middlewares: [invalid]
      service: origin
  middlewares:
    tailnet:
      plugin:
        tailscaleaccess:
          serveListener: "127.0.0.1:$trusted"
          allowedUsers: [alice@example.test]
          debugDecisionLogs: true
    invalid:
      plugin:
        tailscaleaccess:
          serveListener: "127.0.0.1:$trusted"
  services:
    origin:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:$origin_port"
YAML
"$bin" --configFile=static.yml >traefik.log 2>&1 &
pids+=("$!")

probe() {
  curl --noproxy '*' -sS --connect-timeout 1 --max-time 3 \
    -o body -w '%{http_code}' "${@:2}" "http://127.0.0.1:$1/"
}
expect() {
  local want="$1" port="$2" actual
  shift 2
  actual="$(probe "$port" "$@")"
  if [[ "$actual" != "$want" ]]; then
    printf 'Expected %s, got %s\n' "$want" "$actual" >&2
    exit 1
  fi
}
host=(-H 'Host: fixture.example.test')
for _ in {1..150}; do
  status="$(probe "$trusted" "${host[@]}" 2>/dev/null || true)"
  if [[ "$status" == 403 ]]; then break; fi
  sleep 0.1
done
expect 200 "$trusted" "${host[@]}" -H 'Tailscale-User-Login: alice@example.test' -H 'Tailscale-User-Name: A fixture'
[[ "$(cat body)" == "origin-ok" ]]
expect 403 "$trusted" "${host[@]}"
expect 403 "$trusted" "${host[@]}" -H 'Tailscale-User-Login: bob@example.test'
expect 403 "$trusted" "${host[@]}" -H 'Tailscale-User-Login: alice@example.test' -H 'Tailscale-User-Login: bob@example.test'
expect 403 "$other" "${host[@]}" -H 'Tailscale-User-Login: alice@example.test'
expect 404 "$trusted" -H 'Host: invalid.example.test'
expect 200 "$other" -H 'Host: existing.example.test'
[[ "$(cat body)" == "origin-ok" ]]
expect 404 "$trusted" -H 'Host: existing.example.test'
grep -Fq 'level=debug event=access_decision allowed=true reason=allowed' traefik.log
for reason in identity allowlist listener; do
  grep -Fq "level=debug event=access_decision allowed=false reason=$reason" traefik.log
done
if grep -Eq '(alice|bob)@example\.test' traefik.log; then
  echo 'A test login leaked into the Traefik log' >&2
  exit 1
fi
printf 'Traefik / Yaegi %s: all eight routing checks passed\n' "$runtime"

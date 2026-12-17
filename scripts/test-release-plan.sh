#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/release-plan.py"
dir="$(mktemp -d)"
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
git init -q -b master
git config user.name Fixture
git config user.email fixture@example.test
printf 'module example.test/plugin/v3\n' > go.mod
git add go.mod
git commit -qm initial
base="$(git rev-parse HEAD)"
git tag v2.0.0
git tag v3.0.0-rc.1
expect() {
  [[ "$(python3 "$script" 3.0 "$(git rev-parse HEAD)")" == "$1" ]]
}
deny() {
  if python3 "$script" "$1" "$2" >/dev/null 2>&1; then
    echo "unexpected release plan" >&2
    exit 1
  fi
}
expect v3.0.0
git tag -a v3.0.0 -m fixture
expect v3.0.0
git commit --allow-empty -qm next
expect v3.0.1
git tag v3.0.10
expect v3.0.10
git commit --allow-empty -qm another
expect v3.0.11
for malformed in 3 3.0.1 1.0; do
  deny "$malformed" "$(git rev-parse HEAD)"
done
deny 2.0 "$(git rev-parse HEAD)"
deny 3.0 "$base"
git checkout -q --detach "$base"
git commit --allow-empty -qm divergent
deny 3.0 "$(git rev-parse HEAD)"
echo 'Release plan: eleven checks passed'

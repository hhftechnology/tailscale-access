#!/usr/bin/env bash
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/publish-release.sh"
dir="$(mktemp -d)"
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
git init -q work
git -C work config user.name Fixture
git -C work config user.email fixture@example.test
git -C work commit --allow-empty -qm verified
verified="$(git -C work rev-parse HEAD)"
git -C work commit --allow-empty -qm other
other="$(git -C work rev-parse HEAD)"
git clone -q --bare work remote.git
export FIXTURE="$dir/remote.git" VERIFIED="$verified" OTHER="$other"
export TAG=v3.0.0 REF=refs/tags/v3.0.0
mkdir bin
echo 'fixture release notes' > notes.md
cat > bin/gh <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
  "api --method")
    [[ "$3" == POST && "$4" == repos/example/plugin/git/refs &&
       "$5" == -f && "$6" == "ref=$REF" && "$7" == -f && "$8" == "sha=$VERIFIED" ]]
    case "$MODE" in
      create-denied) exit 1 ;;
      claim-other) git --git-dir="$FIXTURE" update-ref "$REF" "$OTHER" ""; exit 1 ;;
      claim-same) git --git-dir="$FIXTURE" update-ref "$REF" "$VERIFIED" ""; exit 1 ;;
      *) git --git-dir="$FIXTURE" update-ref "$REF" "$VERIFIED" "" ;;
    esac
    ;;
  "release view")
    if [[ "$MODE" == already ]]; then echo false; exit 0; fi
    if [[ "$MODE" == draft ]]; then echo true; exit 0; fi
    exit 1
    ;;
  "release create")
    [[ "$3" == "$TAG" && "$4" == --repo && "$5" == example/plugin &&
       "$6" == --verify-tag && "$7" == --title && "$8" == "$TAG" &&
       "$9" == --generate-notes && "${10}" == --notes-file && "$#" == 11 ]]
    [[ "$(git --git-dir="$FIXTURE" rev-parse "$REF^{commit}")" == "$VERIFIED" ]]
    touch "$FIXTURE/published"
    if [[ "$MODE" == tag-moved ]]; then git --git-dir="$FIXTURE" update-ref "$REF" "$OTHER"; fi
    ;;
  *) exit 2 ;;
esac
MOCK
chmod +x bin/gh
export PATH="$dir/bin:$PATH"
reset_fixture() {
  git --git-dir="$FIXTURE" update-ref -d "$REF"
  rm -f -- "$FIXTURE/published"
}
publish() { MODE="$1" bash "$script" example/plugin "$FIXTURE" "$TAG" "$verified" "$dir/notes.md"; }
reject() {
  if publish "$1" > result 2>&1; then
    echo "Unexpected publisher success in $1" >&2
    exit 1
  fi
  grep -Fq "$2" result
}

publish clean
[[ -f "$FIXTURE/published" ]]
reset_fixture
publish claim-same
[[ -f "$FIXTURE/published" ]]
reset_fixture
reject claim-other 'does not resolve to the CI-verified commit'
[[ ! -e "$FIXTURE/published" ]]
reset_fixture
reject create-denied 'found no tag'
[[ ! -e "$FIXTURE/published" ]]
reset_fixture
git --git-dir="$FIXTURE" update-ref "$REF" "$OTHER"
reject already 'does not resolve to the CI-verified commit'
[[ ! -e "$FIXTURE/published" ]]
reset_fixture
git --git-dir="$FIXTURE" update-ref "$REF" "$VERIFIED"
publish already
[[ ! -e "$FIXTURE/published" ]]
reject draft 'already has a draft'
[[ ! -e "$FIXTURE/published" ]]
reset_fixture
git -C work tag -am annotated "$TAG" "$verified"
git -C work push --quiet "$FIXTURE" "$REF"
publish clean
[[ -f "$FIXTURE/published" ]]
reset_fixture
reject tag-moved 'could not be verified afterward'
[[ -f "$FIXTURE/published" ]]
echo 'Release publisher: nine isolated checks passed'

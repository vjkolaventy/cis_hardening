#!/usr/bin/env bash
# Run from a Linux host with Docker. The hardening script runs only in containers.
set -euo pipefail

image=${1:?usage: bash tests/test-cli.sh DEBIAN_IMAGE}
repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
out=$tmp/output
docker pull "$image" >/dev/null
options=(--rm --read-only --network none --cap-drop ALL
         --security-opt=no-new-privileges --env TERM=xterm
         --mount "type=bind,src=$repo,dst=/src,readonly" --workdir /src)
unprivileged=(--user 65534:65534)
cli=("$image" bash /src/cis_hardening.sh)

check() {
    local label=$1 expected=$2 actual=0
    shift 2
    docker run "${options[@]}" "$@" >"$out" 2>&1 || actual=$?
    if [[ $actual != "$expected" ]]; then
        printf 'FAIL %s (expected exit %s, got %s)\n' "$label" "$expected" "$actual" >&2
        cat "$out" >&2
        return 1
    fi
    printf 'ok - %s\n' "$label"
}

contains() {
    if ! grep -Fq -- "$1" "$out"; then
        printf 'Missing expected output: %s\n' "$1" >&2
        cat "$out" >&2
        return 1
    fi
}

plain_output() {
    if LC_ALL=C grep -Eq $'\033|\r' "$out"; then
        printf 'Unexpected terminal control characters in redirected output\n' >&2
        return 1
    fi
    if grep -Eiq 'permission denied|read-only file system' "$out"; then
        printf 'Unexpected filesystem access failure\n' >&2
        cat "$out" >&2
        return 1
    fi
}

check 'unprivileged help' 0 "${unprivileged[@]}" "${cli[@]}" --help
contains --dry-run
contains --apply
contains --no-animation
plain_output

check 'unknown option' 2 "${unprivileged[@]}" "${cli[@]}" --unknown-option
check 'unknown control' 2 "${unprivileged[@]}" "${cli[@]}" --dry-run --controls bogus
check 'unknown role' 2 "${unprivileged[@]}" "${cli[@]}" --dry-run --role bogus
check 'unprivileged dry run on a read-only system' 0 "${unprivileged[@]}" "${cli[@]}" --dry-run
plain_output
check 'root dry run on a read-only system' 0 "${cli[@]}" --dry-run
plain_output
check 'disabled interactive animation' 0 --tty "${unprivileged[@]}" "${cli[@]}" --dry-run --no-animation
if LC_ALL=C grep -Eq $'\033\\[([?]25[hl]|[012]?K)' "$out"; then
    printf 'Found cursor or erase-line animation with --no-animation\n' >&2
    exit 1
fi

printf 'ID=ubuntu\nVERSION_ID=24.04\n' > "$tmp/os-release"
check 'Ubuntu is rejected' 2 "${unprivileged[@]}" \
    --mount "type=bind,src=$tmp/os-release,dst=/etc/os-release,readonly" "${cli[@]}" --dry-run
printf 'ID=debian\nVERSION_ID=11\n' > "$tmp/os-release"
check 'Debian 11 is rejected' 2 "${unprivileged[@]}" \
    --mount "type=bind,src=$tmp/os-release,dst=/etc/os-release,readonly" "${cli[@]}" --dry-run

#!/usr/bin/env bash
# Run from a Linux host with Docker. The hardening script runs only in containers.
set -euo pipefail

image=${1:?usage: bash tests/test-cli.sh LINUX_IMAGE}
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
check 'reject unsupported expiry duration' 2 "${unprivileged[@]}" "${cli[@]}" --dry-run --password-expiry-days 60 --users nobody
check 'reject missing explicit expiry users' 2 "${unprivileged[@]}" "${cli[@]}" --dry-run --password-expiry-days 90
check 'read-only expiry evaluation without shadow privilege' 3 "${unprivileged[@]}" "${cli[@]}" --dry-run --password-expiry-days 90 --users nobody
plain_output
check 'unknown role' 2 "${unprivileged[@]}" "${cli[@]}" --dry-run --role bogus
check 'unprivileged dry run on a read-only system' 3 "${unprivileged[@]}" "${cli[@]}" --dry-run
contains 'PLAN '
plain_output
check 'default audited state reports outstanding reviews' 3 "${unprivileged[@]}" "${cli[@]}"
contains REVIEW
plain_output
check 'apply preflight refuses a container' 2 "${cli[@]}" --apply --controls permissions
check 'root dry run on a read-only system' 3 "${cli[@]}" --dry-run
plain_output
check 'disabled interactive animation' 3 --tty "${unprivileged[@]}" "${cli[@]}" --dry-run --no-animation
if LC_ALL=C grep -Eq $'\033\\[([?]25[hl]|[012]?K)' "$out"; then
    printf 'Found cursor or erase-line animation with --no-animation\n' >&2
    exit 1
fi

printf 'ID=fedora\nVERSION_ID=42\n' > "$tmp/os-release"
check 'Fedora is rejected' 2 "${unprivileged[@]}" \
    --mount "type=bind,src=$tmp/os-release,dst=/etc/os-release,readonly" "${cli[@]}" --dry-run
printf 'ID=debian\nVERSION_ID=11\n' > "$tmp/os-release"
check 'Debian 11 is rejected' 2 "${unprivileged[@]}" \
    --mount "type=bind,src=$tmp/os-release,dst=/etc/os-release,readonly" "${cli[@]}" --dry-run
printf 'ID=ubuntu\nVERSION_ID=20.04\n' > "$tmp/os-release"
check 'Ubuntu 20.04 is rejected' 2 "${unprivileged[@]}" \
    --mount "type=bind,src=$tmp/os-release,dst=/etc/os-release,readonly" "${cli[@]}" --dry-run

animate='source /src/cis_hardening.sh; start_animation Testing; sleep 0.3; stop_animation'
check 'spinner on interactive terminal' 0 --tty "${unprivileged[@]}" "$image" bash -c "$animate"
contains $'\033[2K'
check 'plain redirected spinner' 0 "${unprivileged[@]}" "$image" bash -c "$animate"
[[ ! -s $out ]] || { echo 'Spinner output on redirected streams' >&2; exit 1; }
check 'terminal opt-out' 0 --tty --env NO_COLOR=1 "${unprivileged[@]}" "$image" bash -c "$animate"
[[ ! -s $out ]] || { echo 'Spinner output with NO_COLOR' >&2; exit 1; }

# Drive the same Docker command an operator would run, with a real terminal at
# both ends. Wait for each redraw before pressing the next key.
python3 - "${options[@]}" "${unprivileged[@]}" "$image" <<'PY'
import os
import pty
import select
import subprocess
import sys
import time

def session(env, steps):
    master, slave = pty.openpty()
    cmd = ["docker", "run", "-it", *sys.argv[1:-1], *env, sys.argv[-1],
           "bash", "/src/cis_hardening.sh", "--no-animation"]
    child = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    pending = b""
    transcript = bytearray()
    try:
        for marker, keys in steps:
            deadline = time.monotonic() + 20
            while marker not in pending:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([master], [], [], left)[0]:
                    raise AssertionError(f"waiting for {marker!r}: {bytes(transcript[-1600:])!r}")
                chunk = os.read(master, 8192)
                if not chunk:
                    raise AssertionError(f"session ended before {marker!r}")
                pending += chunk
                transcript.extend(chunk)
            pending = pending.split(marker, 1)[1]
            os.write(master, keys)
        assert child.wait(timeout=10) == 0
        return bytes(transcript)
    finally:
        child.kill()
        child.wait()
        os.close(master)

nav = b"q back"
screen = session(["--env", "LANG=C.UTF-8"], [
    (nav, b"\x1b[B"), (nav, b"\r"),        # Preview
    (nav, b"\x1b[B"), (nav, b"\r"),        # Router
    (nav, b" "), (nav, b"\x1b[B"),         # Remove sysctl
    (nav, b"\x1b[B"), (nav, b" "),         # Add auditd
    (nav, b"\r"), (b"Press Enter to return", b"\r"), (nav, b"q")
])
assert b"role=router controls=permissions,auditd" in screen
assert b"RUN SUMMARY" in screen and b"\x1b[1;36m" in screen
assert "▲ REVIEW".encode() in screen

plain = session(["--env", "NO_COLOR=1"], [(nav, b"\x1b[A"), (nav, b" ")])
assert b"OPERATIONS" in plain and b"\x1b[1;36m" not in plain
print("ok - arrow navigation, checklist changes, audit results and Space to exit")
PY

check 'interactive menu argument and cancellation fixtures' 0 \
    "${unprivileged[@]}" "$image" bash /src/tests/test-menu.sh
cat "$out"

check 'isolated transaction and policy fixtures' 0 \
    --tmpfs /fixtures:rw,nodev,nosuid,noexec,mode=0700 \
    --tmpfs /etc/sysctl.d:rw,nodev,nosuid,noexec,mode=0755 \
    --tmpfs /etc/systemd/system:rw,nodev,nosuid,noexec,mode=0755 \
    "$image" bash /src/tests/test-controls.sh
cat "$out"

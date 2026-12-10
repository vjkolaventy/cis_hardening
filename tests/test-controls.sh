#!/usr/bin/env bash
# This helper is invoked by test-cli.sh in a disposable container with tmpfs fixtures.
set -euo pipefail

[[ -e /.dockerenv ]] || { echo 'test-controls.sh requires its Docker fixture' >&2; exit 2; }
for dir in /fixtures /etc/sysctl.d; do
    [[ $(stat -f -c %T "$dir") == tmpfs ]] || { echo "Missing tmpfs at $dir" >&2; exit 2; }
done

# shellcheck source=cis_hardening.sh
source /src/cis_hardening.sh

die() { echo "FAIL: $*" >&2; exit 1; }
assert_mode() {
    [[ $(stat -c %a "$1") == "$2" ]] || die "wrong mode on $1"
}

# Only the platform gate and external system commands are replaced. main, config
# writing, backup, readback, failure handling and restoration run as shipped.
preflight() { [[ -f /.dockerenv && $(stat -f -c %T /fixtures) == tmpfs ]]; }
systemctl() { [[ $# == 1 && $1 == daemon-reload ]]; }
sysctl() {
    local pair key value
    case $1 in
        -n)
            if [[ -f /fixtures/live/$2 ]]; then cat "/fixtures/live/$2"; else echo 0; fi ;;
        -q)
            [[ $2 == -w ]] || return 1
            pair=$3; key=${pair%%=*}; value=${pair#*=}
            if [[ -f /fixtures/deny && $pair == kernel.kptr_restrict=2 ]]; then return 1; fi
            printf '%s\n' "$value" > "/fixtures/live/$key" ;;
        *) return 1 ;;
    esac
}

# Each call starts with the parser's defaults and releases its transaction lock.
invoke() ( main "$@" )
expect_failure() {
    local status=0
    invoke "$@" > /fixtures/result 2>&1 || status=$?
    if [[ $status != 1 ]]; then cat /fixtures/result >&2; die "expected exit 1, got $status"; fi
    grep -q '^ERROR' /fixtures/result || die 'missing error report'
    if grep -Eq '^PASS|^RESULT  failures=0' /fixtures/result; then die 'failure reported success'; fi
}
mkdir -m 700 /fixtures/live
apply=(--apply --role router --controls sysctl --no-animation)
STATE=/fixtures/failed
printf 'existing local policy\nsecond line\n' > /fixtures/original
cp /fixtures/original "$SYS_FILE"
chmod 600 "$SYS_FILE"
touch /fixtures/deny
expect_failure "${apply[@]}"
runs=("$STATE"/*)
[[ ${#runs[@]} == 1 && -f ${runs[0]}/restored ]] || die 'failed transaction was not restored'
cmp /fixtures/original "$SYS_FILE" || die 'failed update changed prior file'
assert_mode "$SYS_FILE" 600
assert_mode "$STATE" 700
assert_mode "${runs[0]}" 700
assert_mode "${runs[0]}/files" 700
assert_mode "${runs[0]}/manifest" 600
assert_mode "${runs[0]}/runtime" 600
cmp /fixtures/original "${runs[0]}/files/${SYS_FILE//\//_}" || die 'incorrect backup contents'
[[ $(cat /fixtures/live/kernel.randomize_va_space) == 0 ]] || die 'runtime setting not restored'
printf 'ok - failed runtime write restores the original bytes, mode and previous kernel values\n'

rm /fixtures/deny "$SYS_FILE"
STATE=/fixtures/success
invoke "${apply[@]}"
runs=("$STATE"/*)
first=${runs[0]##*/}
[[ -f $SYS_FILE ]] || die 'missing managed configuration'
grep -Fxq $'absent\t'"$SYS_FILE"$'\t-' "$STATE/$first/manifest" || die 'missing absent-file record'
assert_mode "$SYS_FILE" 644
before=$(stat -c '%i' "$SYS_FILE")
cp "$SYS_FILE" /fixtures/expected
invoke "${apply[@]}"
cmp "$SYS_FILE" /fixtures/expected || die 'repeat apply changed content'
[[ $(stat -c '%i' "$SYS_FILE") == "$before" ]] || die 'repeat apply replaced identical file'
[[ $(grep -Fc kernel.kptr_restrict=2 "$SYS_FILE") == 1 ]] || die 'duplicate managed sysctl'
runs=("$STATE"/*)
[[ ${#runs[@]} == 2 ]] || die 'expected two independent runs'
for dir in "${runs[@]}"; do
    if [[ ${dir##*/} != "$first" ]]; then invoke --restore "${dir##*/}"; fi
done
invoke --restore "$first"
[[ ! -e $SYS_FILE ]] || die 'restore retained originally absent file'
invoke --restore "$first"
printf 'ok - repeated apply is idempotent and reverse restore preserves original absence\n'

STATE=/fixtures/legacy
legacy=/etc/sysctl.d/10_cis_hardening_sysctl.conf
printf 'kernel.dmesg_restrict=0\n' > "$legacy"
expect_failure "${apply[@]}"
grep -Fq "$legacy" /fixtures/result || die 'legacy path absent from error'
[[ ! -e $STATE && ! -e $SYS_FILE ]] || die 'legacy conflict reached change phase'
rm "$legacy"

STATE=/fixtures/links
printf 'sentinel\n' > /fixtures/sentinel
ln -s /fixtures/sentinel "$SYS_FILE"
expect_failure "${apply[@]}"
[[ -L $SYS_FILE && $(cat /fixtures/sentinel) == sentinel ]] || die 'followed managed-path symlink'
printf 'ok - legacy files and unsafe config targets prevent writes\n'

sshd() { printf 'port 2222\nport 2022\nport 2222\n'; }
ss() {
    printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=17,fd=3))\n' 2222 2022
}
[[ $(live_ports) == $'2222\n2022' ]] || die 'custom SSH ports were lost or duplicated'
ss() { printf 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=17,fd=3))\n'; }
if live_ports >/dev/null 2>&1; then die 'unverified SSH port accepted'; fi
ROLE=router
if sysctl_settings | grep -E 'rp_filter|forwarding|ip_forward|accept_redirects|send_redirects'; then
    die 'router profile touches forwarding, reverse-path filtering or redirect settings'
fi
printf 'ok - local SSH listener verification and router role settings\n'

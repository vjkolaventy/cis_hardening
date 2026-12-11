#!/usr/bin/env bash
# This job needs the dedicated, disposable Ubuntu GitHub-hosted runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 ]] ||
    { echo 'Refusing to run outside the disposable CI VM' >&2; exit 2; }
[[ ! -e /.dockerenv && -d /run/systemd/system && ! -e /var/lib/cis-hardening ]] ||
    { echo 'A fresh systemd VM is required' >&2; exit 2; }
repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cli=$repo/cis_hardening.sh
# shellcheck source=cis_hardening.sh
source "$cli"

dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
# The owner execute bit introduces harmless drift on a local group backup.
if [[ ! -f /etc/group- ]]; then cp -p /etc/group /etc/group-; fi
chmod u+x /etc/group-
paths=(/etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shadow /etc/shadow-
       /etc/gshadow /etc/gshadow- /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config)
metadata() {
    local path
    for path in "${paths[@]}"; do
        if [[ -e $path ]]; then stat -c '%n %u:%g:%a' -- "$path"; fi
    done
}
metadata > "$dir/before"
bash "$cli" --apply --controls permissions --no-animation | tee "$dir/output"
run_id=$(awk '/^Recovery run / {print $3}' "$dir/output")
[[ -n $run_id && ! -x /etc/group- ]] || { echo 'VM permissions control did not repair the fixture' >&2; exit 1; }
bash "$cli" --restore "$run_id"
metadata > "$dir/after"
cmp "$dir/before" "$dir/after"
printf 'ok - actual permissions apply and complete metadata restore on the systemd VM\n'

# Arm the shipped service and timer with an empty transaction, then trigger
# the real service now so the verifier does not wait for the five-minute timer.
umask 077
secure_state
new_run
arm_watchdog
exec 9<&-
systemd-analyze verify "$ACCESS_UNIT.service" "$ACCESS_UNIT.timer"
systemctl is-active --quiet "$ACCESS_UNIT.timer"
systemctl start "$ACCESS_UNIT.service"
[[ -f $RUN/restored && ! -e $RUN/pending ]]
[[ ! -e /etc/systemd/system/$ACCESS_UNIT.timer && ! -e /etc/systemd/system/$ACCESS_UNIT.service ]]
printf 'ok - actual systemd timer and recovery service armed, ran and cleaned up\n'

# Stage IPv6 policy on the disposable VM and restore it before a reboot.
ipv6_file=/etc/sysctl.d/91-cis-ipv6.conf
[[ ! -e $ipv6_file ]]
printf 'APPLY\n' | script -qec "bash '$cli' --apply --platform ipv6" /dev/null
grep -Fx 'net.ipv6.conf.lo.disable_ipv6 = 1' "$ipv6_file"
bash "$cli" --restore "$(cat /var/lib/cis-hardening/latest)"
[[ ! -e $ipv6_file ]]
echo 'ok - staged IPv6 configuration and restored prior state'

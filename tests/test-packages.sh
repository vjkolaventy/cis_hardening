#!/usr/bin/env bash
# This job inspects the packages supplied by the selected distribution.
set -euo pipefail
[[ -f /.dockerenv ]] || { echo 'Run in a disposable package container' >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get update -qq
apt-get install -y -qq --no-install-recommends aide aide-common libpam-pwquality libpwquality-tools cracklib-runtime wamerican
dpkg-query -W aide aide-common libpam-pwquality libpwquality-tools cracklib-runtime wamerican

help=$(aideinit -h 2>&1) || { printf '%s\n' "$help" >&2; exit 1; }
for opt in -d -o; do
    grep -Fq -- "$opt" <<< "$help" || { echo "Missing aideinit option $opt" >&2; exit 1; }
done
if dpkg-query -L aide aide-common | grep -E '/dailyaidecheck\.timer$' >/dev/null; then
    timer=$(dpkg-query -L aide aide-common | awk '/\/dailyaidecheck\.timer$/ {print;exit}')
    [[ -f $timer && -f ${timer%.timer}.service ]]
    grep -Eq '^OnCalendar=' "$timer"
    echo "Installed schedule: $timer"
elif [[ -x /etc/cron.daily/aide ]]; then
    run-parts --test /etc/cron.daily | grep -Fx /etc/cron.daily/aide
else
    echo 'Packaged AIDE timer or eligible daily cron entry missing' >&2
    exit 1
fi
dpkg-query -L libpam-pwquality | grep -E '/pam_pwquality\.so$' >/dev/null
if printf 'xyz\n' | pwscore >/dev/null 2>&1; then echo 'pwscore accepted a three-character password' >&2; exit 1; fi
# shellcheck source=cis_hardening.sh
source /src/cis_hardening.sh
verify_password_checker
# An unavailable dictionary must prevent the shipped checker from approving PAM.
printf 'dictpath = /missing-ci-dictionary\n' >> /etc/security/pwquality.conf
if verify_password_checker >/dev/null 2>&1; then echo 'Missing dictionary accepted' >&2; exit 1; fi
echo 'ok - installed AIDE options, package schedule, PAM module and pwscore'

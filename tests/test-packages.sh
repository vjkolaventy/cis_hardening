#!/usr/bin/env bash
# This job inspects the packages supplied by the selected distribution.
set -euo pipefail
[[ -f /.dockerenv ]] || { echo 'Run in a disposable package container' >&2; exit 2; }
export LC_ALL=C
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


# Verify the packaged dialog widget is usable with a real pseudo-terminal.
# The child Bash process expands PICKED after running the widget.
# shellcheck disable=SC2016
dialog_output=$(printf '\n' | SHELL=/bin/bash TERM=xterm timeout 8 script -qec \
    'source /src/cis_hardening.sh; dialog_rows Test single "" "Auto|Select candidates" "Manual|Choose rows" && echo "PICKED=$PICKED"' /dev/null)
[[ $dialog_output == *PICKED=1* ]]

# Real dpkg/APT inventory in this disposable container. No host packages are touched.
mkdir -p /fixtures/pkg/DEBIAN
cat > /fixtures/pkg/DEBIAN/control <<'PKG'
Package: cis-cleanup-fixture
Architecture: all
Version: 1
Maintainer: CI <ci@example.invalid>
Description: Synthetic unused dependency
PKG
dpkg-deb --build /fixtures/pkg /fixtures/fixture.deb >/dev/null
dpkg -i /fixtures/fixture.deb >/dev/null
apt-mark auto cis-cleanup-fixture >/dev/null
plan=$(bash /src/cis_hardening.sh --dry-run --remove-unused auto)
[[ $plan == *'Remv cis-cleanup-fixture '* ]]
## dpkg-query expands the format string.
# shellcheck disable=SC2016
dpkg-query -W -f='${db:Status-Status}' cis-cleanup-fixture | grep -Fx installed

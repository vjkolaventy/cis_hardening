#!/usr/bin/env bash
# Exercise menu argument construction and the CLI validation path without host writes.
set -euo pipefail
# shellcheck source=cis_hardening.sh
source /src/cis_hardening.sh

interactive_menu <<< $'1\n' >/dev/null
[[ ${MENU_ARGS[*]} == --audit ]]
parse "${MENU_ARGS[@]}"
[[ $MODE == audit ]]

MENU_ARGS=()
interactive_menu <<< $'2\nrouter\nsysctl,permissions\n' >/dev/null
[[ ${MENU_ARGS[*]} == '--dry-run --role router --controls sysctl,permissions' ]]

MENU_ARGS=()
if interactive_menu <<< $'3\nserver\nsysctl,permissions\nNO\n0\n' >/dev/null; then
    echo 'Cancelled apply unexpectedly returned a selected operation' >&2
    exit 1
else
    [[ $? == 10 ]]
fi

MENU_ARGS=()
interactive_menu <<< $'4\nfirewall\nalice\n192.0.2.0/24\nAPPLY\n' >/dev/null
[[ ${MENU_ARGS[*]} == '--apply --access firewall --admin alice --source 192.0.2.0/24' ]]

MENU_ARGS=()
interactive_menu <<< $'9\n20261211T010101Z-abcdef12\nRESTORE\n' >/dev/null
[[ ${MENU_ARGS[*]} == '--restore 20261211T010101Z-abcdef12' ]]

printf '%s\n' 'ok - interactive menu choices and cancellation'

# Exercise the real entry point with a pseudo-terminal and bounded runtime.
session=$(printf '2\ninvalid\n\n\n0\n' | TERM=xterm LANG=C.UTF-8 timeout 15 \
    script -qec './cis_hardening.sh' /dev/null)
[[ $session == *'◎  Review & plan'* && $session == *$'\e[1;36m'* ]]
[[ $session == *'Invalid role'* && $session == *'Press Enter to return'* ]]
[[ $session != *'CHECK   sysctl'* ]]

session=$(printf '0\n' | TERM=dumb LANG=C NO_COLOR=1 timeout 15 \
    script -qec './cis_hardening.sh' /dev/null)
[[ $session == *'Review & plan'* && $session != *$'\e'* && $session != *'◎'* ]]
printf '%s\n' 'ok - default terminal launch, styling and return to menu'

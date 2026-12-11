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
# Down opens Preview; select router, untick sysctl and add auditd.
session=$(printf '\033[B\n\033[B\n \033[B\033[B \n\nq' | TERM=xterm LANG=C.UTF-8 timeout 35 \
    script -qec './cis_hardening.sh --no-animation' /dev/null)
[[ $session == *'role=router controls=permissions,auditd'* ]]
[[ $session == *'RUN SUMMARY'* && $session == *'Press Enter to return'* ]]
[[ $session == *$'\e[1;36m'* && $session == *'▲ REVIEW'* ]]

# Up wraps from the first row to Exit; Space selects it.
session=$(printf '\033[A ' | TERM=xterm NO_COLOR=1 timeout 10 \
    script -qec './cis_hardening.sh' /dev/null)
[[ $session == *OPERATIONS* && $session != *$'\e[1;36m'* && $session != *'RUN SUMMARY'* ]]

session=$(printf '0\n' | TERM=dumb LANG=C NO_COLOR=1 timeout 10 \
    script -qec './cis_hardening.sh' /dev/null)
[[ $session == *OPERATION* && $session != *$'\e'* ]]
printf '%s\n' 'ok - keyboard navigation, multi-select, audit table and plain terminal'

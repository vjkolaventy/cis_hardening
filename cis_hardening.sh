#!/bin/bash
# Aureum CIS Hardening
# Copyright (c) 2025 Aureum Network Private Limited
# Contributors: Vijay Kolaventy, Abhishek Bandla
# SPDX-License-Identifier: GPL-3.0-or-later

VERSION=2.0
STATE=/var/lib/cis-hardening
SSH_FILE=/etc/ssh/sshd_config.d/00-cis-hardening.conf
SYS_FILE=/etc/sysctl.d/90-cis-hardening.conf
AUDIT_FILE=/etc/audit/rules.d/50-cis-hardening.rules
F2B_FILE=/etc/fail2ban/jail.d/90-cis-hardening.local
PW_FILE=/etc/security/pwquality.conf.d/90-cis-hardening.conf
APT_FILE=/etc/apt/apt.conf.d/99cis-periodic
PLATFORM=''
CLEANUP_SELECTION=''
MODE=audit ROLE=server CONTROLS=sysctl,permissions ACCESS='' ADMIN='' SOURCE='' ACTION='' RUN_ID=''
ANIMATION=1 INTERACTIVE=0 AUDIT_LOGS='' RUN='' SPINNER='' TMPFILE='' FINDINGS=0 FAILURES=0
OS_ID='' OS_SUITE='' USERS='' EXPIRY_DAYS=''
CONTROL_ARG=0 ROLE_ARG=0 MODE_ARG=0 ADMIN_CONTEXT='' ACCESS_UNIT=''

usage() {
    cat <<'HELP'
Aureum CIS Hardening 2.0 | Debian 12/13 and Ubuntu 22.04/24.04/26.04 LTS
  cis_hardening.sh [--audit | --dry-run | --apply] [--role server|router]
                   [--controls sysctl,permissions,auditd,fail2ban,pwquality,updates,clamav,aide]
                   [--audit-logs 2..99] [--no-animation]
  cis_hardening.sh --apply --access ssh|mfa|firewall --admin USER [--source CIDR]
  cis_hardening.sh --confirm-access RUN_ID     From a second SSH session using sudo
  cis_hardening.sh --restore RUN_ID            Restore tracked host configuration
  cis_hardening.sh --apply --install-tools | --apply --upgrade | --apply --init-aide
  cis_hardening.sh --dry-run|--apply --password-expiry-days 90 --users alice,bob
  cis_hardening.sh --interactive [--no-animation]
  cis_hardening.sh --dry-run|--apply --remove-legacy|--remove-unused auto|manual
  cis_hardening.sh --apply|--dry-run --platform TASK
  cis_hardening.sh --help | --version

Run without arguments in a terminal to open the menu. Piped or redirected runs default to audit.
Audit is read-only. Dry-run prints the selected plan and inspects the host.
Apply defaults to sysctl and permissions. Other controls require selection.
Access changes revert after five minutes unless confirmed from a new session.
Firewall adds SSH allowances only to an active UFW. SSH applies a key-only
administration policy. MFA requires a preconfigured PAM OTP stack and enrollment.
Package operations run interactively after an APT simulation. Package transactions
and integrity baselines have different recovery procedures from config restore.
Password aging is opt-in. Select local human accounts only after ruling out MFA
on upstream/uninspected routes (VPN, IdP, desktop). Local SSH/PAM must show plain
password access. Unknown/MFA/key-only accounts and stricter existing limits stay.
Exit 0 completed, 1 operational failure, 2 invalid request/unsupported host,
3 unresolved finding, missing prerequisite, or pending operator verification.
HELP
}

say() { stop_animation; printf '%s\n' "$*"; }
# Lightweight terminal tables. Keep plain CLI records for scripts and logs.
terminal_style() {
    [[ -t 1 && ${TERM:-dumb} != dumb ]]
}
palette() {
    UI_GREEN='' UI_AMBER='' UI_RED='' UI_CYAN='' UI_FOCUS='' UI_RESET=''
    UI_OK='+' UI_NO='x' UI_WARN='!' UI_FOCUS_MARK='>'
    terminal_style || return 0
    case ${menu_locale:-} in
        *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) UI_OK='✓'; UI_NO='✗'; UI_WARN='▲'; UI_FOCUS_MARK='›' ;;
    esac
    if [[ ! -v NO_COLOR ]]; then
        UI_GREEN=$'\e[1;32m'; UI_AMBER=$'\e[1;33m'; UI_RED=$'\e[1;31m'
        [[ $TERM != *256color* ]] || UI_AMBER=$'\e[38;5;214m'
        UI_CYAN=$'\e[1;36m'; UI_FOCUS=$'\e[7m'; UI_RESET=$'\e[0m'
    fi
}

result_row() {
    local status=$1 detail=$2 color icon line width=${COLUMNS:-80}
    case $status in
        PASS|DONE) color=${UI_GREEN:-}; icon=${UI_OK:-+} ;;
        REVIEW) color=${UI_AMBER:-}; icon=${UI_WARN:-!} ;;
        *) color=${UI_RED:-}; icon=${UI_NO:-x} ;;
    esac
    [[ $width =~ ^[0-9]{1,3}$ ]] || width=80
    (( width >= 30 )) || width=30
    (( width <= 120 )) || width=120
    while IFS= read -r line; do
        printf '  %s%s %-7s%s | %s\n' "$color" "$icon" "$status" "${UI_RESET:-}" "$line"
        color=''; icon=' '; status=''
    done < <(printf '%s\n' "$detail" | fold -s -w "$((width-15))")
}

# A finding counts toward exit 3. Confirmed differences have their own visual status.
finding() {
    stop_animation; FINDINGS=$((FINDINGS+1))
    if terminal_style; then result_row REVIEW "$*"; else printf 'REVIEW  %s\n' "$*"; fi
}
mismatch() {
    if terminal_style; then
        stop_animation; FINDINGS=$((FINDINGS+1)); result_row DRIFT "$*"
    else finding "$*"; fi
}
fail() {
    stop_animation; FAILURES=$((FAILURES+1))
    if [[ -t 2 ]] && terminal_style; then result_row ERROR "$*" >&2
    else printf 'ERROR   %s\n' "$*" >&2; fi
    return 1
}
die_usage() { printf 'ERROR   %s\n' "$*" >&2; return 2; }
have() { command -v "$1" >/dev/null 2>&1; }
chosen() { [[ ,$CONTROLS, == *,"$1",* ]]; }
set_action() { [[ -z $ACTION ]] || return 2; ACTION=$1; }
parse() {
    local name
    while (($#)); do
        case $1 in
            --help|-h) usage; return 10 ;;
            --version) say "$VERSION"; return 10 ;;
            --audit|--dry-run|--apply)
                ((MODE_ARG == 0)) || { die_usage 'Select one mode'; return 2; }
                MODE_ARG=1; MODE=${1#--} ;;
            --role|--controls|--audit-logs|--access|--admin|--source|--password-expiry-days|--users|--platform|--restore|--confirm-access|--remove-legacy|--remove-unused)
                [[ $# -ge 2 && -n $2 && $2 != --* ]] || { die_usage "Missing value for $1"; return 2; }
                case $1 in
                    --role) ROLE_ARG=1; ROLE=$2 ;;
                    --controls) CONTROL_ARG=1; CONTROLS=$2 ;;
                    --audit-logs) AUDIT_LOGS=$2 ;;
                    --access) set_action access || return 2; ACCESS=$2 ;;
                    --admin) ADMIN=$2 ;;
                    --source) SOURCE=$2 ;;
                    --password-expiry-days) set_action aging || return 2; EXPIRY_DAYS=$2 ;;
                    --platform) set_action platform || return 2; PLATFORM=$2
                        platform_description >/dev/null || { die_usage 'Unknown platform task'; return 2; } ;;
                    --remove-legacy|--remove-unused)
                        set_action "${1#--}" || return 2
                        case $2 in auto|manual) CLEANUP_SELECTION=$2 ;; *) die_usage 'Choose auto or manual'; return 2 ;; esac ;;
                    --users) USERS=$2 ;;
                    --restore|--confirm-access) set_action "${1#--}" || return 2; RUN_ID=$2 ;;
                esac
                shift ;;
            --init-aide|--install-tools|--upgrade) set_action "${1#--}" || return 2 ;;
            --no-animation) ANIMATION=0 ;;
            --interactive) INTERACTIVE=1 ;;
            *) die_usage "Unknown option $1"; return 2 ;;
        esac
        shift
    done
    [[ $ROLE == server || $ROLE == router ]] || { die_usage 'Invalid role'; return 2; }
    [[ $CONTROLS =~ ^[a-z0-9]+(,[a-z0-9]+)*$ ]] || { die_usage 'Invalid control list'; return 2; }
    local -a names
    IFS=, read -ra names <<< "$CONTROLS"
    for name in "${names[@]}"; do
        case $name in sysctl|permissions|auditd|fail2ban|pwquality|updates|clamav|aide) ;; *) die_usage "Unknown control $name"; return 2 ;; esac
    done
    [[ -z $AUDIT_LOGS ]] || { [[ $AUDIT_LOGS =~ ^([2-9]|[1-9][0-9])$ ]] && chosen auditd; } ||
        { die_usage '--audit-logs requires auditd and 2..99'; return 2; }
    if [[ -n $ACTION ]]; then
        (( CONTROL_ARG == 0 && ROLE_ARG == 0 && INTERACTIVE == 0 )) || { die_usage 'Use a separate operation'; return 2; }
        case $ACTION in
            restore|confirm-access)
                [[ $MODE_ARG == 0 && $RUN_ID =~ ^[0-9]{8}T[0-9]{6}Z-[[:alnum:]]{8}$ ]] ||
                    { die_usage 'Specify the recorded run ID and no mode'; return 2; } ;;
            *) [[ $MODE == apply || $MODE == dry-run ]] || { die_usage 'Specify --apply or --dry-run'; return 2; } ;;
        esac
    fi
    if [[ $ACTION == aging ]]; then
        [[ $EXPIRY_DAYS == 90 && $USERS =~ ^[a-z_][a-z0-9_-]*(,[a-z_][a-z0-9_-]*)*$ ]] ||
            { die_usage 'Password aging requires --password-expiry-days 90 and --users user1,user2'; return 2; }
    elif [[ -n $USERS ]]; then die_usage '--users requires --password-expiry-days 90'; return 2; fi
    if [[ $ACTION == access ]]; then
        [[ $ACCESS =~ ^(ssh|mfa|firewall)$ && $ADMIN =~ ^[a-z_][a-z0-9_-]*$ && $ADMIN != root ]] ||
            { die_usage 'Choose ssh, mfa or firewall and a non-root --admin'; return 2; }
        if [[ $ACCESS == firewall ]]; then
            [[ -n $SOURCE ]] || { die_usage 'Firewall requires --source CIDR'; return 2; }
        else
            [[ -z $SOURCE ]] || { die_usage '--source is for firewall'; return 2; }
        fi
    elif [[ -n $ADMIN || -n $SOURCE ]]; then
        die_usage '--admin/--source require --access'; return 2
    fi
    if ((INTERACTIVE)) && { ((MODE_ARG || CONTROL_ARG || ROLE_ARG)) || [[ -n $ACTION || -n $AUDIT_LOGS ]]; }; then
        die_usage 'Use --interactive alone (optionally with --no-animation)'; return 2
    fi
}

start_animation() {
    local label=$1 owner_pid=$BASHPID
    [[ $ANIMATION == 1 && -t 1 && -t 2 && -n ${TERM:-} && $TERM != dumb && ! -v NO_COLOR ]] || return 0
    (
        local -a frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
        local i=0
        while kill -0 "$owner_pid" 2>/dev/null; do
            printf '\r\033[2K\033[36m%s\033[0m  %s' "${frames[i]}" "$label" >&2 || break
            i=$(( (i+1) % ${#frames[@]} )); sleep 0.1 || break
        done
    ) &
    SPINNER=$!
}
stop_animation() {
    if [[ -n $SPINNER ]]; then
        kill "$SPINNER" 2>/dev/null || :
        wait "$SPINNER" 2>/dev/null || :
        SPINNER=; printf '\r\033[2K' >&2
    fi
}
cleanup() {
    stop_animation
    [[ -z $TMPFILE ]] || rm -f -- "$TMPFILE"
    if [[ -n $RUN && -e $RUN/in-progress && ! -e $RUN/ready ]]; then
        printf 'Incomplete transaction %s. Recover with --restore %s\n' "$RUN_ID" "$RUN_ID" >&2
    fi
}

preflight() {
    local ID='' VERSION_ID='' VERSION_CODENAME='' container_status
    [[ -r /etc/os-release ]] || { die_usage 'Cannot identify OS'; return 2; }
    # shellcheck disable=SC1091
    . /etc/os-release
    case "$ID:$VERSION_ID" in
        debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;;
        *) die_usage "Supported targets are Debian 12/13 and Ubuntu 22.04/24.04/26.04 LTS. Detected $ID $VERSION_ID"; return 2 ;;
    esac
    OS_ID=$ID; OS_SUITE=$VERSION_CODENAME
    if [[ $MODE != apply && $ACTION != restore && $ACTION != confirm-access ]]; then return 0; fi
    (( EUID == 0 )) || { die_usage 'Changes require root'; return 2; }
    [[ -d /run/systemd/system && ! -e /etc/pve && ! -e /usr/bin/pveversion && ! -e /.dockerenv && ! -e /run/.containerenv ]] ||
        { die_usage 'Writes require a supported systemd host or VM. Proxmox hosts and containers are audit-only'; return 2; }
    have systemd-detect-virt || { die_usage 'Cannot establish virtualization scope'; return 2; }
    systemd-detect-virt --container --quiet; container_status=$?
    (( container_status == 1 )) || { die_usage 'Container or unknown virtualization scope'; return 2; }
    systemctl show --property=Version --value >/dev/null || { die_usage 'systemd unavailable'; return 2; }
}

# Parent directory checks cover links embedded in otherwise legitimate paths.
trusted_dir() {
    local dir=$1 owner mode
    while [[ $dir != / ]]; do
        [[ -d $dir && ! -L $dir ]] || return 1
        read -r owner mode < <(stat -c '%u %a' -- "$dir") || return 1
        (( owner == 0 && (8#$mode & 0022) == 0 )) || return 1
        dir=$(dirname -- "$dir") || return 1
    done
}
allowed_path() {
    case $1 in
        "$SYS_FILE"|"$SSH_FILE"|"$AUDIT_FILE"|"$F2B_FILE"|"$APT_FILE"|"$PW_FILE"|/etc/audit/auditd.conf|\
        /etc/passwd|/etc/passwd-|/etc/group|/etc/group-|/etc/shadow|/etc/shadow-|/etc/gshadow|/etc/gshadow-|\
        /etc/sudoers|/etc/sudoers.d|/etc/ssh/sshd_config|/etc/ufw/user.rules|/etc/ufw/user6.rules|\
        /etc/systemd/system/cis-clam-scan.service|/etc/systemd/system/cis-clam-scan.timer|\
        /etc/sysctl.d/91-cis-ipv6.conf|/etc/modprobe.d/91-cis-modules.conf|/etc/modprobe.d/91-cis-usb-storage.conf|\
        /etc/ufw/ufw.conf|/etc/default/ufw|/etc/chkrootkit/chkrootkit.conf|/etc/ssh/sshd_config.d/00-cis-no-root.conf|\
        /etc/pam.d/su|/etc/pam.d/login|/etc/pam.d/sshd|/etc/issue|/etc/issue.net|/etc/default/grub.d/91-cis-audit.cfg|\
        /boot/grub/grub.cfg|/etc/systemd/journald.conf.d/91-cis.conf|/etc/security/limits.d/91-cis-core.conf|\
        /var/lib/aide/aide.db|/var/lib/aide/aide.db.new) return 0 ;;
        *) return 1 ;;
    esac
}
secure_state() {
    trusted_dir /var/lib || return 1
    if [[ ! -e $STATE && ! -L $STATE ]]; then mkdir -m 700 -- "$STATE" || return 1; fi
    trusted_dir "$STATE" && [[ $(stat -c %a "$STATE") == 700 ]] || return 1
    exec 9<"$STATE" || return 1
    flock -w 30 9 || { fail 'Another transaction holds the lock'; return 1; }
}
new_run() {
    RUN=$(mktemp -d "$STATE/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX") || return 1
    RUN_ID=${RUN##*/}
    mkdir -m 700 "$RUN/files" && touch "$RUN/manifest" "$RUN/runtime" || return 1
    if [[ -s $STATE/latest ]]; then cp -- "$STATE/latest" "$RUN/previous" || return 1; fi
    printf '%s\n' "$RUN_ID" > "$RUN/new-latest" && mv -fT "$RUN/new-latest" "$STATE/latest" || return 1
    touch "$RUN/in-progress" && say "Recovery run $RUN_ID"
}

# Record original metadata only for permission controls. Other entries retain full metadata.
snapshot() {
    local kind=$1 path=$2 meta
    allowed_path "$path" && trusted_dir "$(dirname "$path")" && [[ ! -L $path ]] || return 1
    if awk -F '\t' -v p="$path" '$2==p {found=1} END {exit !found}' "$RUN/manifest"; then return 0; fi
    if [[ -e $path ]]; then
        meta=$(stat -c '%u:%g:%a' -- "$path") || return 1
        if [[ $kind == file ]]; then
            [[ -f $path && $(stat -c %h -- "$path") == 1 ]] || return 1
            cp -a -- "$path" "$RUN/files/${path//\//_}" || return 1
        fi
    else
        kind=absent; meta=-
    fi
    printf '%s\t%s\t%s\n' "$kind" "$path" "$meta" >> "$RUN/manifest"
}
write_config() {
    local path=$1 mode=$2 content=$3 dir
    dir=$(dirname -- "$path") || return 1
    snapshot file "$path" || return 1
    TMPFILE=$(mktemp "$dir/.cis-hardening.XXXXXXXX") || return 1
    if [[ -e $path ]]; then cp --preserve=all -- "$path" "$TMPFILE" || return 1; fi
    printf '%s\n' "$content" > "$TMPFILE" && chown root:root "$TMPFILE" && chmod "$mode" "$TMPFILE" || return 1
    if [[ -f $path ]] && cmp -s "$TMPFILE" "$path" && [[ $(stat -c '%u:%g:%a' "$path") == "0:0:$mode" ]]; then
        rm -f -- "$TMPFILE" || return 1
    else
        mv -fT -- "$TMPFILE" "$path" || return 1
    fi
    TMPFILE=
}
record() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$RUN/runtime"; }
active_timer() { systemctl is-enabled --quiet "$1" && systemctl is-active --quiet "$1"; }
track_timer() {
    local unit=$1 enabled active
    enabled=$(systemctl is-enabled "$unit" 2>/dev/null) || :
    active=$(systemctl is-active "$unit" 2>/dev/null) || :
    [[ $enabled == enabled || $enabled == disabled ]] && [[ $active == active || $active == inactive ]] || return 1
    record timer "$unit" "$enabled:$active" && systemctl enable --now "$unit" && active_timer "$unit"
}

sysctl_settings() {
    cat <<'SYS'
kernel.randomize_va_space=2
kernel.kptr_restrict=2
kernel.dmesg_restrict=1
kernel.yama.ptrace_scope=1
fs.protected_hardlinks=1
fs.protected_symlinks=1
fs.suid_dumpable=0
net.ipv4.tcp_syncookies=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.icmp_ignore_bogus_error_responses=1
SYS
    if [[ $ROLE == server ]]; then
        cat <<'SYS'
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
SYS
        if [[ -d /proc/sys/net/ipv6 ]]; then
            cat <<'SYS'
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0
net.ipv6.conf.all.accept_source_route=0
net.ipv6.conf.default.accept_source_route=0
SYS
        fi
    fi
}
control_sysctl() {
    local key val actual settings family forwarding dev knob merged persisted
    settings=$(sysctl_settings) || return 1
    if [[ $MODE == apply ]]; then
        if [[ $ROLE == server ]]; then
            for family in ipv4 ipv6; do
                [[ -d /proc/sys/net/$family ]] || continue
                if ! forwarding=$(sysctl -n "net.$family.conf.all.forwarding") || [[ $forwarding != 0 ]]; then
                    fail "Active or unknown $family forwarding; review --role router"; return 1
                fi
            done
        fi
        while IFS='=' read -r key val; do
            actual=$(sysctl -n "$key") || return 1
            record sysctl "$key" "$actual" || return 1
        done <<< "$settings"
        write_config "$SYS_FILE" 644 "# Managed by Aureum CIS Hardening
$settings" || return 1
    fi
    while IFS='=' read -r key val; do
        if [[ $MODE == apply ]]; then sysctl -q -w "$key=$val" || return 1; fi
        actual=$(sysctl -n "$key" 2>/dev/null) || { [[ $MODE != apply ]] || return 1; finding "Cannot inspect $key"; continue; }
        if [[ $actual != "$val" ]]; then
            [[ $MODE != apply ]] || return 1
            mismatch "$key is $actual, expected $val"
        elif terminal_style; then
            stop_animation; result_row PASS "$key = $val (running kernel)"
        fi
    done <<< "$settings"
    if merged=$(systemd-analyze cat-config sysctl.d 2>/dev/null); then
        while IFS='=' read -r key val; do
            persisted=$(awk -F= -v key="$key" '
                /^[[:space:]]*[#;]/ {next}
                {gsub(/[[:space:]]/,"",$1); sub(/^-/,"",$1); gsub(/\//,".",$1)}
                $1==key {v=$2; sub(/[;#].*/,"",v); gsub(/[[:space:]]/,"",v)} END{print v}' <<< "$merged") || return 1
            if [[ $persisted != "$val" ]]; then finding "Boot policy for $key is ${persisted:-unset}, expected $val"; fi
        done <<< "$settings"
    else finding 'Cannot verify merged sysctl.d boot policy'; fi
    if [[ $ROLE == server ]]; then
        for dev in /proc/sys/net/{ipv4,ipv6}/conf/*; do
            [[ -d $dev && $dev != */all && $dev != */default ]] || continue
            for knob in accept_redirects send_redirects accept_source_route; do
                [[ -r $dev/$knob ]] || continue
                read -r actual < "$dev/$knob" || return 1
                [[ $actual == 0 || $actual == -1 ]] || finding "Review interface override $dev/$knob=$actual"
            done
        done
    fi
    if [[ $MODE != apply && ! -f $SYS_FILE ]]; then finding "Persistent baseline missing at $SYS_FILE"; fi
}
control_permissions() {
    local path group cap uid gid mode target expected_uid
    while read -r path group cap; do
        [[ -e $path || -L $path ]] || continue
        if [[ -L $path ]] || ! trusted_dir "$(dirname "$path")"; then finding "Inspect unsafe path $path"; [[ $MODE != apply ]] || return 1; continue; fi
        if [[ $path == /etc/sudoers.d ]]; then [[ -d $path ]] || return 1
        else [[ -f $path && $(stat -c %h "$path") == 1 ]] || return 1; fi
        read -r uid gid mode < <(stat -c '%u %G %a' "$path") || return 1
        # Preserve root-only shadow access when the distribution already uses it.
        if [[ $group == shadow && $gid == root ]]; then group=root; fi
        target=$(printf '%o' "$((8#$mode & 8#$cap))") || return 1
        if [[ $uid == 0 && $gid == "$group" && $target == "$mode" ]]; then
            if terminal_style; then stop_animation; result_row PASS "$path  root:$group  $mode"; fi
            continue
        fi
        if [[ $MODE == apply ]]; then
            snapshot meta "$path" && chown "root:$group" "$path" && chmod "$target" "$path" || return 1
            expected_uid=$(stat -c '%u:%G:%a' "$path") || return 1
            [[ $expected_uid == "0:$group:$target" ]] || return 1
        else mismatch "$path owner/mode $uid:$gid:$mode exceeds root:$group:$cap"; fi
    done <<'PATHS'
/etc/passwd root 644
/etc/passwd- root 644
/etc/group root 644
/etc/group- root 644
/etc/shadow shadow 640
/etc/shadow- shadow 640
/etc/gshadow shadow 640
/etc/gshadow- shadow 640
/etc/sudoers root 440
/etc/sudoers.d root 755
/etc/ssh/sshd_config root 600
PATHS
}
ssh_ports() {
    local effective
    effective=$(sshd -T) || return 1
    awk '$1=="port" && $2 ~ /^[0-9]+$/ && $2>0 && $2<=65535 {if(!seen[$2]++) print $2; n++} END {exit !n}' <<< "$effective"
}
live_ports() {
    local ports port listeners socket_list='' triggered='' socket_ports=''
    ports=$(ssh_ports) && listeners=$(ss -H -ltnp) || return 1
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        triggered=$(systemctl show -p Triggers --value ssh.socket) && [[ " $triggered " == *' ssh.service '* ]] || return 1
        socket_list=$(systemctl show -p Listen --value ssh.socket) || return 1
        socket_ports=$(awk '{for(i=2;i<=NF;i++) if($i=="(Stream)") {n=split($(i-1),a,":"); if(a[n]~/^[0-9]+$/) print a[n]}}' <<< "$socket_list" | sort -nu) || return 1
        [[ -n $socket_ports ]] || return 1
        ports=$socket_ports
    fi
    while read -r port; do
        awk -v p="$port" -v socket="$socket_list" '$4 ~ (":" p "$") && (/"sshd"/ || (socket!="" && /"systemd",pid=1,/)) {ok=1} END {exit !ok}' <<< "$listeners" ||
            { printf 'Cannot verify sshd owns configured TCP port %s\n' "$port" >&2; return 1; }
    done <<< "$ports"
    printf '%s\n' "$ports"
}
audit_rules() {
    local p
    for p in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config; do
        [[ ! -e $p ]] || printf -- '-w %s -p wa -k cis_identity\n' "$p"
    done
}
control_auditd() {
    local rules loaded status rule path content
    if ! have auditctl || [[ ! -d /etc/audit/rules.d ]]; then finding 'Install auditd and review storage capacity'; return 0; fi
    systemctl is-enabled --quiet auditd.service || finding 'Enable auditd at boot after reviewing local policy'
    systemctl is-active --quiet auditd.service || { finding 'auditd.service needs activation'; return 0; }
    rules=$(audit_rules) && [[ -n $rules ]] || return 1
    if ! status=$(auditctl -s 2>/dev/null) || ! loaded=$(auditctl -l 2>/dev/null); then
        finding 'Kernel audit status requires audit privileges'; return 0
    fi
    if ! grep -Eq '^enabled [12]$' <<< "$status"; then mismatch 'Kernel auditing disabled'; return 0; fi
    if [[ $MODE == apply ]]; then
        write_config "$AUDIT_FILE" 640 "$rules" || return 1
        if [[ -n $AUDIT_LOGS ]]; then
            content=$(awk -v n="$AUDIT_LOGS" '
                /^[[:space:]]*num_logs[[:space:]]*=/ {if (!a++) print "num_logs = " n; next}
                /^[[:space:]]*max_log_file_action[[:space:]]*=/ {if (!b++) print "max_log_file_action = ROTATE"; next}
                {print} END {if (!a) print "num_logs = " n; if (!b) print "max_log_file_action = ROTATE"}' /etc/audit/auditd.conf) || return 1
            write_config /etc/audit/auditd.conf 640 "$content" && record reload auditd - && auditctl --signal reload || return 1
        fi
    fi
    while read -r rule; do
        grep -Fxq -- "$rule" <<< "$loaded" && continue
        if [[ $MODE != apply ]]; then mismatch "Kernel audit rule missing: $rule"; continue; fi
        if grep -q '^enabled 2$' <<< "$status"; then finding 'Immutable kernel audit policy; rules staged for reboot'; return 0; fi
        read -r _ path _ <<< "$rule"
        record watch "$path" cis_identity && auditctl -w "$path" -p wa -k cis_identity || return 1
        loaded=$(auditctl -l) && grep -Fxq -- "$rule" <<< "$loaded" || return 1
    done <<< "$rules"
    if [[ ! -r $AUDIT_FILE || $(cat "$AUDIT_FILE" 2>/dev/null) != "$rules" ]]; then finding 'Persistent managed audit rules differ from expected watches'; fi
    if ! systemctl cat auditd.service audit-rules.service 2>/dev/null | grep -E '(augenrules|audit-rules).*--load' >/dev/null; then
        finding 'Verify the boot rule loader compiles rules.d on this audit package'
    fi
    if [[ -r /etc/audit/auditd.conf ]]; then
        awk -F= '/^[ \t]*(max_log_file|num_logs|max_log_file_action|space_left_action|admin_space_left_action|disk_full_action)[ \t]*=/ {print "AUDIT   " $0}' /etc/audit/auditd.conf
    fi
}
control_fail2ban() {
    local ports joined config actual action property verified=0
    if systemctl is-active --quiet crowdsec-firewall-bouncer.service 2>/dev/null; then
        finding 'Host CrowdSec firewall bouncer is active. Verify SSH log acquisition, current decisions and enforcement before adding another firewall action'
        if [[ $MODE == apply ]]; then return 0; fi
    elif systemctl is-active --quiet crowdsec.service 2>/dev/null || have cscli; then
        finding 'Verify CrowdSec host SSH coverage and remediation with cscli bouncers list. A Traefik integration covers web traffic'
    fi
    if ! have fail2ban-client || [[ ! -d /etc/fail2ban/jail.d ]]; then finding 'Fail2ban unavailable'; return 0; fi
    ports=$(live_ports) || { finding 'Fail2ban requires verified sshd listeners (socket activation needs manual review)'; return 0; }
    joined=$(paste -sd, <<< "$ports") || return 1
    if [[ $MODE == apply ]]; then
        systemctl is-active --quiet fail2ban.service || { finding 'Activate the packaged Fail2ban service first'; return 0; }
        config="[sshd]
enabled = true
backend = systemd
port = $joined"
        write_config "$F2B_FILE" 644 "$config" && fail2ban-client -t &&
            record reload fail2ban - && fail2ban-client reload || return 1
    fi
    if ! fail2ban-client status sshd >/dev/null 2>&1; then finding 'Fail2ban SSH jail inactive'; return 0; fi
    if [[ ! -r $F2B_FILE ]] || ! grep -Fxq "port = $joined" "$F2B_FILE"; then finding "Review SSH jail action ports against $joined"; fi
    # Action parameters are backend-specific. Show the live actions for operator verification.
    actual=$(fail2ban-client get sshd actions) || return 1
    say "JAIL    $actual"
    while read -r action; do
        [[ $action =~ ^[a-zA-Z0-9_-]+$ ]] || continue
        property=$(fail2ban-client get sshd action "$action" port 2>/dev/null) || continue
        if [[ $property == "$joined" || ( $joined == 22 && $property == ssh ) ]]; then verified=1; fi
    done <<< "$actual"
    (( verified )) || finding "Verify live SSH ban action covers ports $joined"
}
verify_password_checker() {
    local score
    # Synthetic input, never passed to an account or used as a credential.
    score=$(printf '%s\n' 'Ra5@wK3!gZ8%Tj7+Vn2?Fu9=Qe4#Lp6^Dx1&Hy8' | pwscore) || {
        fail 'Strong quality probe failed. Check CrackLib dictionaries and local password policy'; return 1
    }
    [[ $score =~ ^([0-9]|[1-9][0-9]|100)$ ]] || { fail 'pwscore returned an invalid quality score'; return 1; }
    if printf '%s\n' 'xyz' | pwscore >/dev/null 2>&1; then fail 'Password quality check accepted a three-character password'; return 1; fi
}
control_pwquality() {
    if ! have pwscore || [[ ! -d /etc/security/pwquality.conf.d ]]; then
        finding 'Install libpam-pwquality and libpwquality-tools'; return 0
    fi
    if ! grep -Eq '^[[:space:]]*password[[:space:]]+(requisite|required)[[:space:]]+pam_pwquality\.so([[:space:]]|$)' /etc/pam.d/common-password; then
        finding 'Activate Debian pwquality profile with pam-auth-update and verify control order'; return 0
    fi
    # PAM module arguments can override libpwquality configuration, whereas
    # pwscore exercises the library only. Preserve the host's PAM stack.
    if awk '
        /^[[:space:]]*password[[:space:]]/ {
            opts=0
            for (i=1; i<=NF; i++) {
                if ($i ~ /^#/) break
                if (opts && $i !~ /^(retry=[0-9]+|debug|use_authtok|try_first_pass|use_first_pass)$/) found=1
                if ($i ~ /(^|\/)pam_pwquality\.so$/) opts=1
            }
        } END {exit !found}' /etc/pam.d/common-password; then
        finding 'PAM pwquality arguments may override or limit library policy. Verify the active account password-change path'
    fi
    verify_password_checker || return 1
    if [[ $MODE == apply ]]; then
        write_config "$PW_FILE" 644 'minlen = 14
minclass = 3
difok = 4
maxrepeat = 3
enforce_for_root' || return 1
        verify_password_checker || return 1
    fi
    if [[ ! -r $PW_FILE ]]; then mismatch 'Managed password quality policy missing'; fi
    if grep -Eiq '^[[:space:]]*(minlen|minclass|difok|maxrepeat|enforce_for_root)[[:space:]=]' /etc/security/pwquality.conf; then
        finding 'Main pwquality.conf can override drop-ins; verify local policy'
    fi
}
control_updates() {
    local config timers unit
    have unattended-upgrade || { finding 'Install unattended-upgrades'; return 0; }
    if [[ $MODE == apply ]]; then
        write_config "$APT_FILE" 644 'APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";' || return 1
        for unit in apt-daily.timer apt-daily-upgrade.timer; do track_timer "$unit" || return 1; done
    fi
    config=$(apt-config dump) || return 1
    for timers in Enable Update-Package-Lists Unattended-Upgrade; do
        grep -Fxq "APT::Periodic::$timers \"1\";" <<< "$config" || finding "Review effective APT::Periodic::$timers"
    done
    for unit in apt-daily.timer apt-daily-upgrade.timer; do active_timer "$unit" || finding "$unit not active and enabled"; done
    say 'ORIGINS Effective unattended-upgrades matching rules'
    awk '/^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins):: /' <<< "$config"
    finding 'Review security-origin coverage for this suite and every vendor repository'
}
control_clamav() {
    local service timer
    have clamscan || { finding 'ClamAV scanner unavailable'; return 0; }
    if [[ $MODE == apply ]]; then
        [[ -d /home && -d /var/tmp ]] || return 1
        service='[Unit]
Description=Scan local home and temporary files with ClamAV
[Service]
Type=oneshot
ExecStart=/usr/bin/clamscan --recursive --infected --cross-fs=no /home /var/tmp
Nice=15
IOSchedulingClass=idle
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only'
        timer='[Unit]
Description=Daily ClamAV file scan
[Timer]
OnCalendar=daily
RandomizedDelaySec=45min
Persistent=true
[Install]
WantedBy=timers.target'
        write_config /etc/systemd/system/cis-clam-scan.service 644 "$service" &&
            write_config /etc/systemd/system/cis-clam-scan.timer 644 "$timer" &&
            systemd-analyze verify cis-clam-scan.service cis-clam-scan.timer &&
            systemctl daemon-reload && track_timer cis-clam-scan.timer || return 1
    fi
    active_timer cis-clam-scan.timer || finding 'Scheduled ClamAV scan is inactive'
    systemctl is-active --quiet clamav-freshclam.service || finding 'Verify ClamAV signature refresh'
    finding 'Review scan results in the journal and configure delivery to a monitored destination'
}
control_aide() {
    local timer=dailyaidecheck.timer
    have aide || { finding 'AIDE unavailable'; return 0; }
    if [[ ! -s /var/lib/aide/aide.db && ! -s /var/lib/aide/aide.db.gz ]]; then
        finding 'No default AIDE baseline. Establish trusted state before --apply --init-aide'; return 0
    fi
    if [[ $(systemctl show -p LoadState --value "$timer" 2>/dev/null) == loaded ]]; then
        if [[ $MODE == apply ]]; then track_timer "$timer" || return 1; fi
        active_timer "$timer" || finding "Verify packaged AIDE schedule ($timer)"
    elif [[ -x /etc/cron.daily/aide ]] && systemctl is-active --quiet cron.service; then
        if grep -Eq "^[[:space:]]*CRON_DAILY_RUN=['\"]?(no|false|0)" /etc/default/aide; then
            finding 'Packaged AIDE cron check is disabled in /etc/default/aide'
        elif run-parts --test /etc/cron.daily | grep -Fx '/etc/cron.daily/aide' >/dev/null; then
            say 'AIDE    Packaged daily cron check is eligible to run'
        else finding 'AIDE daily cron entry is not eligible to run'; fi
    else finding 'Verify packaged AIDE cron or timer schedule'; fi
}

# Identify the actual TCP connection held by an sshd ancestor, independent of
# client-supplied environment. A second sudo login must use a new TCP connection.
ssh_session() {
    local pid=$PPID comm parent rows row exe owner ports port
    rows=$(ss -Hntp state established) && ports=$(live_ports) || return 1
    while [[ $pid =~ ^[0-9]+$ && $pid -gt 1 ]]; do
        read -r comm < "/proc/$pid/comm" || return 1
        case $comm in sshd|sshd-session|sshd-auth)
            exe=$(readlink "/proc/$pid/exe") || return 1
            owner=$(awk '/^Uid:/ {print $3}' "/proc/$pid/status") || return 1
            if [[ $owner == 0 && ( $exe == /usr/sbin/sshd || $exe == /usr/lib/openssh/sshd-session || $exe == /usr/lib/openssh/sshd-auth ) ]]; then
                while read -r port; do
                    row=$(awk -v p="pid=$pid," -v port="$port" 'index($0,p) && $3 ~ (":" port "$") {print $3, $4; exit}' <<< "$rows") || return 1
                    if [[ -n $row ]]; then printf '%s\n' "$row"; return 0; fi
                done <<< "$ports"
            fi ;;
        esac
        parent=$(awk '/^PPid:/ {print $2}' "/proc/$pid/status") || return 1
        pid=$parent
    done
    return 1
}
admin_session() {
    local groups uid local_ep peer laddr addr lport
    uid=$(id -u "$ADMIN") && [[ $uid != 0 && ${SUDO_USER:-} == "$ADMIN" ]] || return 1
    groups=$(id -Gn "$ADMIN") && [[ " $groups " == *' sudo '* ]] || return 1
    visudo -c >/dev/null && sudo -n -l -U "$ADMIN" >/dev/null || return 1
    SESSION=$(ssh_session) || return 1
    read -r local_ep peer <<< "$SESSION"
    lport=${local_ep##*:}; laddr=${local_ep%:*}; addr=${peer%:*}
    laddr=${laddr#[}; laddr=${laddr%]}; addr=${addr#[}; addr=${addr%]}
    [[ $lport =~ ^[0-9]+$ && $addr =~ ^[a-fA-F0-9.:]+$ && $laddr =~ ^[a-fA-F0-9.:]+$ ]] || return 1
    ADMIN_CONTEXT="user=$ADMIN,addr=$addr,host=$addr,laddr=$laddr,lport=$lport"
}
verify_key() {
    local user=$1 home keys owner mode
    home=$(getent passwd "$user" | cut -d: -f6) || return 1
    keys="$home/.ssh/authorized_keys"
    [[ $home == /* && -f $keys && ! -L $keys ]] || return 1
    read -r owner mode < <(stat -c '%U %a' "$keys") || return 1
    [[ $owner == "$user" || $owner == root ]] && (( (8#$mode & 0022) == 0 )) &&
        ssh-keygen -l -f "$keys" >/dev/null 2>&1
}
mfa_ready() {
    local user line users home token owner mode stack pam_file=${1:-/etc/pam.d/sshd}
    # Validate the active or proposed SSH-only stack and every enrolled account.
    canonical_pam "$pam_file" || return 1
    line=$(awk '$1=="auth" || $1=="-auth" || ($1=="@include" && $2 !~ /^common-(account|password|session)$/) {sub(/[[:space:]]*#.*/,""); print $0}' "$pam_file") || return 1
    [[ $line =~ ^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_google_authenticator\.so[[:space:]]*$ ]] || return 1
    for stack in common-account common-password common-session; do
        [[ -r /etc/pam.d/$stack ]] && canonical_pam "/etc/pam.d/$stack" || return 1
        if grep -Eq '^[[:space:]]*(-?auth[[:space:]]|@include[[:space:]])' "/etc/pam.d/$stack"; then return 1; fi
    done
    users=$(sshd -T -C "$ADMIN_CONTEXT" | awk '$1=="allowusers" {for(i=2;i<=NF;i++) print $i}') || return 1
    [[ -n $users ]] && grep -Fxq "$ADMIN" <<< "$users" || return 1
    while read -r user; do
        [[ $user =~ ^[a-z_][a-z0-9_-]*$ ]] && verify_key "$user" || return 1
        home=$(getent passwd "$user" | cut -d: -f6) || return 1
        token=$home/.google_authenticator
        [[ -s $token && ! -L $token ]] || return 1
        read -r owner mode < <(stat -c '%U %a' "$token") || return 1
        [[ $owner == "$user" ]] && (( (8#$mode & 0177) == 0 )) || return 1
    done <<< "$users"
}
watchdog_paths() { ACCESS_UNIT=cis-hardening-revert-$RUN_ID; }
arm_watchdog() {
    local dir=/etc/systemd/system
    watchdog_paths
    trusted_dir "$dir" && [[ ! -e $dir/$ACCESS_UNIT.timer && ! -L $dir/$ACCESS_UNIT.timer &&
        ! -e $dir/$ACCESS_UNIT.service && ! -L $dir/$ACCESS_UNIT.service ]] || return 1
    # Serialize the recovery functions already loaded in this process. The caller
    # may have launched a checkout from an unprivileged, writable directory.
    {
        printf '%s\n' '#!/bin/bash' 'PATH=/usr/sbin:/usr/bin:/sbin:/bin' 'export PATH LC_ALL=C' 'umask 077' 'set -o pipefail'
        declare -p STATE RUN_ID SYS_FILE SSH_FILE AUDIT_FILE F2B_FILE PW_FILE APT_FILE
        declare -f say fail terminal_style result_row stop_animation trusted_dir allowed_path secure_state open_run watchdog_paths disarm_watchdog restore_files finish_restore restore_run
        cat <<'RECOVERY'
TMPFILE=''
SPINNER=''
FAILURES=0
trap '[[ -z $TMPFILE ]] || rm -f -- "$TMPFILE"' EXIT
secure_state && open_run || exit 1
[[ -e $RUN/pending ]] || exit 0
restore_run
RECOVERY
    } > "$RUN/revert.sh" && chmod 700 "$RUN/revert.sh" || return 1
    cat > "$RUN/watchdog.service" <<EOF
[Unit]
Description=Restore pending CIS access transaction $RUN_ID
ConditionPathExists=$RUN/pending
After=network.target
[Service]
Type=oneshot
ExecStart=/bin/bash $RUN/revert.sh
Restart=on-failure
RestartSec=15
EOF
    cat > "$RUN/watchdog.timer" <<EOF
[Unit]
Description=Deadline for CIS access transaction $RUN_ID
[Timer]
OnActiveSec=5min
AccuracySec=1s
[Install]
WantedBy=timers.target
EOF
    install -m 644 "$RUN/watchdog.service" "$dir/$ACCESS_UNIT.service" &&
        install -m 644 "$RUN/watchdog.timer" "$dir/$ACCESS_UNIT.timer" &&
        touch "$RUN/pending" && systemctl daemon-reload &&
        systemctl enable --now "$ACCESS_UNIT.timer" && active_timer "$ACCESS_UNIT.timer"
}
disarm_watchdog() {
    local dir=/etc/systemd/system
    watchdog_paths
    systemctl disable --now "$ACCESS_UNIT.timer" || return 1
    rm -f -- "$dir/$ACCESS_UNIT.timer" "$dir/$ACCESS_UNIT.service" &&
        systemctl daemon-reload && rm -f -- "$RUN/pending"
}
verify_ssh_policy() {
    local config=$1 auth=$2 line
    for line in "authenticationmethods $auth" 'permitrootlogin no' 'passwordauthentication no' 'pubkeyauthentication yes' 'permitemptypasswords no' 'maxauthtries 4' 'logingracetime 60'; do
        grep -Fxiq "$line" <<< "$config" || { fail "Effective SSH setting differs: $line"; return 1; }
    done
    if [[ $ACCESS == mfa ]]; then
        grep -Fxiq 'usepam yes' <<< "$config" && grep -Fxiq 'kbdinteractiveauthentication yes' <<< "$config" || return 1
    fi
}
access_transaction() {
    local ports port content auth config old_sessions fw_status pam_candidate='' reply
    admin_session || { fail 'Use sudo from a real SSH session of the named member of sudo'; return 1; }
    if ! systemctl is-active --quiet ssh.service || ! sshd -t || ! ports=$(live_ports); then
        fail 'Cannot verify running SSH service and listeners'; return 1
    fi
    if [[ $ACCESS == firewall ]]; then
        if ! have python3 || ! python3 -I -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1],strict=True); sys.exit(n.prefixlen == 0 or n.is_multicast)' "$SOURCE" ||
            ! fw_status=$(ufw status) || ! grep -Fxq 'Status: active' <<< "$fw_status"; then
            fail 'Select a valid scoped management network and an active UFW'; return 1
        fi
    else
        verify_key "$ADMIN" || { fail 'Cannot verify standard administrator authorized_keys'; return 1; }
        [[ -d /etc/ssh/sshd_config.d ]] || return 1
        if [[ $ACCESS == mfa ]] && ! mfa_ready; then
            # Offer conversion only for a single standard common-auth include.
            [[ -t 0 && -t 1 ]] && canonical_pam /etc/pam.d/sshd &&
                [[ $(grep -Ec '^[[:space:]]*@include[[:space:]]+common-auth[[:space:]]*
    fi
    new_run && printf '%s\n' "$ADMIN" > "$RUN/admin" && printf '%s\n' "$ACCESS" > "$RUN/access" || return 1
    if [[ $ACCESS == firewall ]]; then
        snapshot file /etc/ufw/user.rules && snapshot file /etc/ufw/user6.rules && record reload ufw - || return 1
    else
        snapshot file "$SSH_FILE" && record reload ssh - || return 1
        if [[ -n $pam_candidate ]]; then snapshot file /etc/pam.d/sshd || return 1; fi
    fi
    arm_watchdog || { fail "Could not arm rollback. Inspect $RUN"; return 1; }
    if [[ $ACCESS == firewall ]]; then
        for port in $ports; do ufw allow proto tcp from "$SOURCE" to any port "$port" || return 1; done
        ufw status numbered || return 1
    else
        if [[ -n $pam_candidate ]]; then
            write_config /etc/pam.d/sshd 644 "$pam_candidate" && mfa_ready || return 1
        fi
        auth=publickey
        content='PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
LoginGraceTime 60
MaxAuthTries 4'
        if [[ $ACCESS == mfa ]]; then
            auth=publickey,keyboard-interactive:pam
            content+=$'\nUsePAM yes\nKbdInteractiveAuthentication yes'
        fi
        write_config "$SSH_FILE" 600 "$content
AuthenticationMethods $auth" && sshd -t && config=$(sshd -T -C "$ADMIN_CONTEXT") || return 1
        verify_ssh_policy "$config" "$auth" || return 1
        systemctl reload ssh.service && systemctl is-active --quiet ssh.service || return 1
    fi
    old_sessions=$(ss -Hntp state established) || return 1
    awk '{print $3, $4}' <<< "$old_sessions" > "$RUN/existing-sessions" || return 1
    printf '%s\n' "$SOURCE" > "$RUN/source" && touch "$RUN/ready" || return 1
    finding "Open a new SSH TCP connection as $ADMIN, then sudo $0 --confirm-access $RUN_ID within five minutes"
}
open_run() {
    RUN=$STATE/$RUN_ID
    trusted_dir "$RUN" && [[ $(stat -c %a "$RUN") == 700 && -f $RUN/manifest && ! -L $RUN/manifest && -f $RUN/runtime && ! -L $RUN/runtime ]]
}
confirm_access() {
    if ! open_run || [[ ! -f $RUN/pending || ! -f $RUN/ready ]] || ! read -r ADMIN < "$RUN/admin" || ! admin_session; then
        fail 'Confirmation requires the staged administrator and a real SSH connection'; return 1
    fi
    local result=0 auth config
    [[ -s $RUN/existing-sessions && -r $RUN/existing-sessions ]] && read -r ACCESS < "$RUN/access" || return 1
    grep -Fxq "$SESSION" "$RUN/existing-sessions" || result=$?
    case $result in 0) fail 'Open a new TCP connection, disabling SSH multiplexing'; return 1 ;; 1) ;; *) return 1 ;; esac
    if [[ $ACCESS == firewall ]]; then
        local peer port rule_dump
        peer=$(awk '{print $2}' <<< "$SESSION"); peer=${peer%:*}; peer=${peer#[}; peer=${peer%]}
        read -r SOURCE < "$RUN/source" || return 1
        python3 -I -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); a=getattr(a,"ipv4_mapped",None) or a; sys.exit(a not in ipaddress.ip_network(sys.argv[2]))' "$peer" "$SOURCE" ||
            { fail 'Confirm from inside the allowed management network'; return 1; }
        port=${SESSION%% *}; port=${port##*:}
        rule_dump=$(ufw show added) || return 1
        # UFW may canonicalize /32 and /128 networks to an individual address.
        python3 -I -c '
import ipaddress, shlex, sys
source, port = ipaddress.ip_network(sys.argv[1]), sys.argv[2]
for line in sys.stdin:
    fields = shlex.split(line)
    if fields[:2] != ["ufw", "allow"] or len(fields) != 10:
        continue
    pairs = dict(zip(fields[2::2], fields[3::2]))
    try:
        match = ipaddress.ip_network(pairs.get("from", "")) == source
    except ValueError:
        continue
    if match and pairs.get("to") == "any" and pairs.get("proto") == "tcp" and pairs.get("port") == port:
        sys.exit(0)
sys.exit(1)' "$SOURCE" "$port" <<< "$rule_dump" ||
            { fail 'Cannot verify the new source-specific UFW rule'; return 1; }
    elif [[ $ACCESS == ssh || $ACCESS == mfa ]]; then
        auth=publickey
        if [[ $ACCESS == mfa ]]; then auth=publickey,keyboard-interactive:pam; fi
        config=$(sshd -T -C "$ADMIN_CONTEXT") && verify_ssh_policy "$config" "$auth" || return 1
    else fail 'Unknown recorded access operation'; return 1; fi
    disarm_watchdog && touch "$RUN/confirmed" && rm -f -- "$RUN/in-progress" && say "Confirmed administrator access for $RUN_ID"
}
restore_files() {
    local kind path meta uid gid mode copy dir
    while IFS=$'\t' read -r kind path meta; do
        [[ -n $kind ]] || continue
        allowed_path "$path" && trusted_dir "$(dirname "$path")" && [[ ! -L $path ]] || return 1
        case $kind in
            absent) [[ ! -d $path ]] && rm -f -- "$path" || return 1 ;;
            meta) if [[ $path == /etc/sudoers.d ]]; then [[ -d $path ]] || return 1
                else [[ -f $path && $(stat -c %h "$path") == 1 ]] || return 1; fi
                IFS=: read -r uid gid mode <<< "$meta"
                [[ $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ && $mode =~ ^[0-7]{1,4}$ ]] &&
                    chown "$uid:$gid" "$path" && chmod "$mode" "$path" || return 1 ;;
            file) copy=$RUN/files/${path//\//_}
                [[ -f $copy && ! -L $copy ]] || return 1
                dir=$(dirname -- "$path") && TMPFILE=$(mktemp "$dir/.cis-restore.XXXXXXXX") &&
                    cp --preserve=all -- "$copy" "$TMPFILE" && mv -fT -- "$TMPFILE" "$path" || return 1
                TMPFILE= ;;
            *) return 1 ;;
        esac
    done < "$RUN/manifest"
}
finish_restore() {
    if [[ -s $STATE/latest && $(<"$STATE/latest") == "$RUN_ID" ]]; then
        if [[ -s $RUN/previous ]]; then
            cp -- "$RUN/previous" "$RUN/previous.tmp" && mv -fT "$RUN/previous.tmp" "$STATE/latest" || return 1
        else rm -f -- "$STATE/latest" || return 1; fi
    fi
    rm -f -- "$RUN/in-progress"
}
restore_run() {
    local kind key value enabled active loaded order
    open_run || { fail 'Unknown or unsafe recovery run'; return 1; }
    [[ ! -e $RUN/restored ]] || { finish_restore && say "Already restored $RUN_ID"; return $?; }
    if [[ -s $STATE/latest && $(<"$STATE/latest") != "$RUN_ID" ]]; then
        fail "Restore the newest run first: $(<"$STATE/latest")"; return 1
    fi
    # Quiesce/disable timers before removing unit files they depend upon.
    order=$(tac "$RUN/runtime") || return 1
    while IFS=$'\t' read -r kind key value; do
        [[ $kind == timer ]] || continue
        case $key in cis-clam-scan.timer|apt-daily.timer|apt-daily-upgrade.timer|dailyaidecheck.timer|chrony.service|chkrootkit.timer) ;; *) return 1 ;; esac
        IFS=: read -r enabled active <<< "$value"
        case $active in inactive) systemctl stop "$key" || return 1 ;; active) systemctl start "$key" || return 1 ;; *) return 1 ;; esac
        case $enabled in disabled) systemctl disable "$key" || return 1 ;; enabled) systemctl enable "$key" || return 1 ;; *) return 1 ;; esac
    done <<< "$order"
    if [[ -s $RUN/manifest ]]; then restore_files && systemctl daemon-reload || return 1; fi
    while IFS=$'\t' read -r kind key value; do
        case $kind in
            sysctl) [[ $key =~ ^(kernel|net|fs)\.[a-z0-9_.]+$ && $value =~ ^-?[0-9]+$ ]] && sysctl -q -w "$key=$value" || return 1 ;;
            watch)
                allowed_path "$key" && [[ $value == cis_identity ]] && loaded=$(auditctl -l) || return 1
                if grep -Fxq -- "-w $key -p wa -k cis_identity" <<< "$loaded"; then auditctl -W "$key" -p wa -k cis_identity || return 1; fi ;;
            reload) case $key in journald) systemctl restart systemd-journald || return 1 ;; ssh) sshd -t && systemctl reload ssh.service || return 1 ;;
                ufw) ufw reload || return 1 ;; fail2ban) fail2ban-client -t && fail2ban-client reload || return 1 ;;
                auditd) auditctl --signal reload || return 1 ;; *) return 1 ;; esac ;;
            rebuild) [[ $key == initramfs ]] && update-initramfs -u || return 1 ;;
            firewall) case $value in active) ufw --force enable && ufw reload || return 1 ;; inactive) ufw --force disable || return 1 ;; *) return 1 ;; esac ;;
            aging) restore_age "$key" "$value" || return 1 ;;
            baseline) say "Preserved integrity database $key; manage it separately from host configuration" ;;
            ''|timer) ;;
            *) return 1 ;;
        esac
    done <<< "$order"
    if [[ -e $RUN/pending ]]; then disarm_watchdog || return 1; fi
    touch "$RUN/restored" && finish_restore && say "Restored configuration and tracked runtime settings for $RUN_ID"
}

# Emit only non-secret local aging fields. Never move hashes into shell
# variables, logs or recovery records. Empty shadow aging fields mean unset.
aging_metadata() {
    local user=$1 entry uid home shell limits lo hi nss status
    [[ -r /etc/passwd && -r /etc/shadow && -r /etc/login.defs ]] || return 1
    entry=$(awk -F: -v u="$user" '$1==u {n++; print $3, $6, $7} END {exit n!=1}' /etc/passwd) || return 1
    read -r uid home shell <<< "$entry"
    limits=$(awk '$1=="UID_MIN" {lo=$2} $1=="UID_MAX" {hi=$2} END {print lo,hi}' /etc/login.defs) || return 1
    read -r lo hi <<< "$limits"
    [[ $uid =~ ^[0-9]+$ && $lo =~ ^[0-9]+$ && $hi =~ ^[0-9]+$ ]] || return 1
    awk -F: -v id="$uid" '$3==id {n++} END {exit n!=1}' /etc/passwd || return 1
    nss=$(getent passwd "$user" | cut -d: -f3) || return 1
    [[ $nss == "$uid" && $user != root && $uid -ne 0 ]] || return 1
    if (( uid < lo || uid > hi )) || [[ $home != /* || $shell == */nologin || $shell == */false ]] ||
        ! grep -Fxq "$shell" /etc/shells; then
        printf '%s system -1 -1 -1 -1 -1\n' "$uid"; return 0
    fi
    status=$(awk -F: -v u="$user" '
        $1==u {
            n++
            if ($2=="") lock="empty"
            else if ($2~/^[!*]/) lock="locked"
            else if ($2~/^\$/) lock="usable"
            else lock="unknown"
            printf "%s",lock
            for(i=3;i<=8;i++) {
                if(i==6) continue
                if($i!="" && $i!~/^(-1|0|[1-9][0-9]*)$/) bad=1
                printf " %s",($i=="" ? "-1" : $i)
            }
            print ""
        }
        END {exit n!=1 || bad}' /etc/shadow) || return 1
    printf '%s %s\n' "$uid" "$status"
}

# A single global effective context is representative only when the active
# service uses the standard configuration tree and no source-dependent Match.
plain_ssh_layout() {
    local file args environment envfiles start_stamp now primary modified
    systemctl is-active --quiet ssh.service || return 1
    args=$(systemctl show -p ExecStart --value ssh.service) || return 1
    # Require the packaged daemon command; unrecognized options may point at
    # another config. Quotes here denote literal systemd command placeholders.
    case $args in
        *"argv[]=/usr/sbin/sshd -D \$SSHD_OPTS ;"*|*'argv[]=/usr/sbin/sshd -D ;'*) ;;
        *) return 1 ;;
    esac
    if [[ -e /etc/default/ssh ]]; then
        awk '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ {next}
            /^[[:space:]]*SSHD_OPTS=/ {
                sub(/^[[:space:]]*SSHD_OPTS=[[:space:]]*/,""); sub(/[[:space:]]*#.*/,"")
                gsub(/[[:space:]]/,""); if($0!="" && $0!="\"\"" && $0!="\047\047") bad=1
                next
            }
            {bad=1}
            END {exit bad}' /etc/default/ssh || return 1
    fi
    environment=$(systemctl show -p Environment --value ssh.service) || return 1
    [[ $environment != *'SSHD_OPTS='* ]] || return 1
    envfiles=$(systemctl show -p EnvironmentFiles --value ssh.service) || return 1
    [[ -z $envfiles || $envfiles == '/etc/default/ssh (ignore_errors=yes)' ]] || return 1
    start_stamp=$(systemctl show -p ActiveEnterTimestamp --value ssh.service) || return 1
    now=$(date -d "$start_stamp" +%s) || return 1
    for file in /etc/ssh/sshd_config.d /etc/default/ssh; do
        [[ -e $file ]] || continue
        modified=$(stat -Lc %Y "$file") && [[ $modified -lt $now ]] || return 1
    done
    for file in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        if [[ ! -e $file ]]; then [[ $file == '/etc/ssh/sshd_config.d/*.conf' ]] && continue; return 1; fi
        [[ -f $file && -r $file && ! -L $file ]] || return 1
        modified=$(stat -c %Y "$file") && [[ $modified -lt $now ]] || return 1
        primary=0
        if [[ $file == /etc/ssh/sshd_config ]]; then primary=1; fi
        awk -v primary="$primary" '
            {sub(/#.*/,""); if(!NF) next}
            $0!~/^[[:space:]]*[a-zA-Z][a-zA-Z0-9]*[[:space:]]+[^[:space:]]/ {bad=1}
            {k=tolower($1)}
            k=="match" || k=="include" && (!primary || NF!=2 || $2!="/etc/ssh/sshd_config.d/*.conf") {bad=1}
            END {exit bad}' "$file" || return 1
    done
}

canonical_pam() {
    # Case-insensitive PAM directives and continued lines require a full PAM
    # parser. Leave noncanonical files to an operator rather than inferring MFA.
    awk '
        /\\[[:space:]]*$/ || /\r/ {bad=1}
        /^[[:space:]]*#/ || NF==0 {next}
        $1!~/^(@include|-?(auth|account|password|session))$/ {bad=1}
        END {exit bad}' "$1"
}
standard_pam_auth() {
    local file
    # Accept only the conventional local UNIX authentication path. A custom
    # provider, conditional substack or credential module needs operator review.
    awk '
        $1=="@include" || $1=="-auth" {bad=1}
        $1=="auth" {
            if($2=="[success=1" && $3=="default=ignore]" && $4=="pam_unix.so") {unix++; u=NR}
            else if($2=="requisite" && $3=="pam_deny.so") {deny++; d=NR}
            else if($2=="required" && $3=="pam_permit.so") {permit++; p=NR}
            else if($2!="optional" || $3!="pam_cap.so") bad=1
        }
        END {exit bad || unix!=1 || deny!=1 || permit!=1 || !(u<d && d<p)}' /etc/pam.d/common-auth || return 1
    for file in login sshd sudo su common-auth common-account common-session common-password common-session-noninteractive; do
        [[ -r /etc/pam.d/$file ]] && canonical_pam "/etc/pam.d/$file" || return 1
        # Non-auth management groups can still deny login or invoke an external
        # provider. Recognize packaged local modules, and reject unknown paths.
        awk '
            /^[[:space:]]*#/ || NF==0 || $1=="@include" {next}
            {
                matched=0
                for(i=2;i<=NF;i++) {
                    if($i~/^#/) break
                    if($i~/\.so$/) {
                        mod=$i
                        if(mod!~/^pam_(unix|deny|permit|cap|rootok|nologin|faildelay|securetty|env|group|wheel|limits|motd|lastlog|mail|keyinit|umask|systemd|loginuid|selinux|namespace|mkhomedir|warn|pwquality|pwhistory)\.so$/) bad=1
                        matched++
                    }
                }
                if(matched!=1 || /[[:space:]](include|substack)[[:space:]]/) bad=1
            }
            END {exit bad}' "/etc/pam.d/$file" || return 1
    done
    for file in login sshd sudo su; do
        [[ -r /etc/pam.d/$file ]] || return 1
        awk '
            $1=="@include" {
                if($2=="common-auth") n++
                else if($2!~/^common-(account|password|session|session-noninteractive)$/) bad=1
            }
            $1=="-auth" {bad=1}
            $1=="auth" && $3!~/^pam_(rootok|nologin|faildelay|securetty|env|group|wheel)\.so$/ {bad=1}
            END {exit bad || n!=1}' "/etc/pam.d/$file" || return 1
    done
    for file in common-account common-password common-session common-session-noninteractive; do
        [[ -r /etc/pam.d/$file ]] || return 1
        if grep -Eq '^[[:space:]]*(-?auth[[:space:]]|@include[[:space:]])' "/etc/pam.d/$file"; then return 1; fi
    done
}
aging_auth() {
    local user=$1 cfg methods home ADMIN=$1 ADMIN_CONTEXT
    if ! plain_ssh_layout || ! sshd -t; then say unknown; return 0; fi
    ADMIN_CONTEXT="user=$user,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
    cfg=$(sshd -T -C "$ADMIN_CONTEXT") || { say unknown; return 0; }
    if grep -Eiq '^(kerberosauthentication|gssapiauthentication|hostbasedauthentication) yes$' <<< "$cfg"; then say unknown; return 0; fi
    methods=$(awk '$1=="authenticationmethods" {$1=""; sub(/^ /,""); print}' <<< "$cfg") || return 1
    if [[ $methods == publickey,keyboard-interactive:pam ]] &&
        grep -Fxq 'usepam yes' <<< "$cfg" && grep -Fxq 'kbdinteractiveauthentication yes' <<< "$cfg" &&
        mfa_ready; then say mfa; return 0; fi
    if [[ $methods == publickey ]] || { [[ $methods == any ]] && grep -Fxq 'passwordauthentication no' <<< "$cfg" &&
        grep -Fxq 'kbdinteractiveauthentication no' <<< "$cfg"; }; then say key-only; return 0; fi
    home=$(getent passwd "$user" | cut -d: -f6) || { say unknown; return 0; }
    if [[ $methods != any && $methods != password ]] || ! grep -Fxq 'passwordauthentication yes' <<< "$cfg" ||
        ! grep -Fxq 'usepam yes' <<< "$cfg" || grep -Eq '^(allowusers|allowgroups|denyusers|denygroups) ' <<< "$cfg" ||
        [[ ! -d $home || ! -x $home || -e $home/.google_authenticator || -L $home/.google_authenticator ||
           -e $home/.config/Yubico/u2f_keys || -e /etc/u2f_mappings ]] ||
        ! standard_pam_auth; then say unknown; return 0; fi
    say plain
}
restore_age() {
    local user=$1 info=$2 old_uid old_max new_max data uid state current
    IFS=: read -r old_uid old_max new_max <<< "$info"
    [[ $user =~ ^[a-z_][a-z0-9_-]*$ && $user != root && $old_uid =~ ^[0-9]+$ &&
        $old_max =~ ^(-1|[0-9]+)$ && $new_max == 90 ]] || return 1
    data=$(aging_metadata "$user") || return 1
    read -r uid state _ _ current _ _ <<< "$data"
    [[ $uid == "$old_uid" && $state != system ]] || return 1
    [[ $current != "$old_max" ]] || return 0
    [[ $current == "$new_max" ]] || { fail "Password age for $user changed independently; review before recovery"; return 1; }
    chage -M "$old_max" "$user" || return 1
    data=$(aging_metadata "$user") || return 1
    read -r uid state _ _ current _ _ <<< "$data"
    [[ $uid == "$old_uid" && $current == "$old_max" ]]
}
age_accounts() {
    local user data uid state last min max inactive expires classification today age check check_uid check_last check_max
    local -a targets
    local -A seen=()
    today=$(( $(date -u +%s) / 86400 ))
    IFS=, read -ra targets <<< "$USERS"
    say 'SCOPE   Named accounts attest that upstream MFA and other uninspected sign-in paths have been ruled out.'
    for user in "${targets[@]}"; do
        [[ ! -v "seen[$user]" ]] || continue
        seen[$user]=1
        data=$(aging_metadata "$user") || { finding "$user: cannot verify an eligible local account and read its aging fields"; continue; }
        read -r uid state last min max inactive expires <<< "$data"
        case $state in
            locked|system) say "SKIP    $user: $state account"; continue ;;
            usable) ;;
            *) finding "$user: password status is $state"; continue ;;
        esac
        if (( expires >= 0 && expires <= today )); then say "SKIP    $user: account already expired"; continue; fi
        classification=$(aging_auth "$user") || return 1
        case $classification in
            mfa) say "EXEMPT  $user: required SSH MFA verified; max age stays $max"; continue ;;
            key-only) say "SKIP    $user: SSH key-only; max age stays $max"; continue ;;
            plain) ;;
            *) finding "$user: MFA unknown, custom or conditional; max age stays $max"; continue ;;
        esac
        if (( max >= 0 && max <= 90 )); then say "KEEP    $user: existing max $max days"; continue; fi
        if (( last <= 0 || min > 90 || last > today )); then finding "$user: inconsistent or unset change date/minimum; max age stays $max"; continue; fi
        age=$((today-last))
        say "PLAN    $user: password max $max -> 90 days; last changed $age days ago"
        if (( age >= 90 )); then say "NOTICE  $user: password may be immediately due for change"; fi
        if (( inactive >= 0 && age >= 90 + inactive )); then
            finding "$user: inactivity limit would immediately block access; arrange a password change first"; continue
        fi
        if [[ $MODE == apply ]]; then
            check=$(aging_metadata "$user") || { finding "$user: account changed during inspection; retry dry-run"; continue; }
            if [[ $check != "$data" ]]; then finding "$user: account or aging fields changed during inspection; retry dry-run"; continue; fi
            if [[ -z $RUN ]]; then new_run || return 1; fi
            record aging "$user" "$uid:$max:90" && chage -M 90 "$user" || return 1
            check=$(aging_metadata "$user") || return 1
            read -r check_uid _ check_last _ check_max _ _ <<< "$check"
            [[ $check_uid == "$uid" && $check_last == "$last" && $check_max == 90 ]] || return 1
            say "APPLIED $user: max age verified at 90 days"
        fi
    done
}

legacy_paths() {
    local p
    for p in /etc/sysctl.d/10_cis_hardening_sysctl.conf /etc/ssh/sshd_config.d/10_cis_hardening_sshd.conf \
        /etc/modprobe.d/cis_hardening.conf /etc/modules-load.d/cis_netfilter.conf /etc/systemd/system/lock-modules.service; do
        [[ ! -e $p && ! -L $p ]] || printf '%s\n' "$p"
    done
    for p in /etc/sysctl.conf /etc/ssh/sshd_config /etc/pam.d/sshd /etc/pam.d/common-password \
        /etc/default/grub /etc/fstab /etc/security/pwquality.conf /etc/fail2ban/jail.local; do
        [[ -r $p ]] || continue
        if grep -Eq '^# Aureum CIS Hardening - Start|^[[:space:]]*auth.*pam_google_authenticator\.so.*nullok' "$p"; then printf '%s\n' "$p"; fi
    done
}
host_audit() {
    local users shadow groups holds origins config p actual armor ntp output resolved
    if terminal_style; then printf '\n%s  HOST AUDIT%s\n  %-9s | %s\n' "$UI_CYAN" "$UI_RESET" STATUS DETAIL; fi
    if users=$(awk -F: '$3==0 {print $1}' /etc/passwd); then
        [[ $users == root ]] || finding "Review UID-zero accounts: $users"
    else finding 'Cannot inspect local accounts'; fi
    if [[ -r /etc/shadow ]]; then
        shadow=$(awk -F: '$2=="" {print $1}' /etc/shadow) || return 1
        [[ -z $shadow ]] || finding "Empty password fields for: $shadow"
        if awk -F: '$1=="root" && $2 !~ /^[!*]/ {ok=1} END {exit !ok}' /etc/shadow; then
            finding 'Root password is usable. Verify independent sudo and console recovery before deciding on locking'
        fi
    else finding 'Root privilege required to inspect shadow'; fi
    groups=$(getent group sudo) || groups=
    say "ADMINS  ${groups:-No sudo group found}"
    if have visudo; then visudo -c >/dev/null 2>&1 || finding 'sudo policy unavailable or invalid'; else finding 'visudo unavailable'; fi
    if have sshd && sshd -t 2>/dev/null && config=$(sshd -T 2>/dev/null); then
        awk '/^(port|permitrootlogin|passwordauthentication|authenticationmethods|kbdinteractiveauthentication|maxauthtries|kexalgorithms) / {print "SSH     " $0}' <<< "$config"
        grep -Fxiq 'permitrootlogin no' <<< "$config" || finding 'Review root login in effective SSH policy'
        grep -Fxiq 'passwordauthentication no' <<< "$config" || finding 'Review SSH password access and key enrollment'
        finding 'Verify Match policies and MFA using each administrator login context'
    else finding 'Cannot validate effective SSH configuration'; fi
    if have ufw && output=$(ufw status verbose 2>/dev/null); then
        say "$output"; grep -Fxq 'Status: active' <<< "$output" || finding 'UFW inactive; verify the active firewall backend'
    else finding 'Inspect nftables or the active host firewall and allowed management sources'; fi
    if have aa-status; then
        if aa-status --enabled && armor=$(aa-status --enforced 2>/dev/null) && [[ $armor =~ ^[0-9]+$ && $armor -gt 0 ]]; then
            say "APPARMOR $armor profiles in enforce mode"
        else finding 'AppArmor kernel activation or enforced profiles unverified'; fi
    else finding 'Install AppArmor tooling to verify enforced profiles'; fi
    ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null) || ntp=
    [[ $ntp == yes ]] || finding 'Clock synchronization unverified; inspect chrony or systemd-timesyncd'
    if have apt-mark && holds=$(apt-mark -o Dir::Cache::pkgcache='' -o Dir::Cache::srcpkgcache='' showhold 2>/dev/null); then
        if [[ -n $holds ]]; then finding "Review package holds: $holds"; else say 'APT     No package holds'; fi
    else finding 'Package holds unverified'; fi
    if have apt-cache; then
        start_animation 'Reading package origins'
        origins=$(apt-cache -o Dir::Cache::pkgcache='' -o Dir::Cache::srcpkgcache='' policy 2>/dev/null) || origins=
        stop_animation
        awk '/release .*o=/ {print "REPO    " $0}' <<< "$origins"
        if [[ $OS_ID == ubuntu ]]; then
            grep -F "o=Ubuntu," <<< "$origins" | grep -F "a=$OS_SUITE-security," >/dev/null ||
                finding "Ubuntu $OS_SUITE-security pocket absent from cached policy; verify source lists and cache freshness"
        else
            grep -F "o=Debian," <<< "$origins" | grep -F "n=$OS_SUITE-security," >/dev/null ||
                finding "Debian $OS_SUITE-security archive absent from cached policy; verify source lists and cache freshness"
        fi
    fi
    if [[ $OS_ID == ubuntu ]]; then
        finding 'Verify Ubuntu Pro security-status and entitlement for Universe, ESM Apps/Infra and third-party packages'
    elif have check-support-status; then
        output=$(check-support-status 2>/dev/null); resolved=$?
        if ((resolved != 0)) || [[ -n $output ]]; then finding "Review Debian package support status: $output"; fi
    else finding 'Package-level support inventory requires debian-security-support'; fi
    if [[ -e /run/reboot-required ]]; then finding 'Package-maintainer reboot marker present'
    else say 'BOOT    No package-maintainer reboot marker'; fi
    for p in /boot /home /tmp /var/tmp /dev/shm /proc /var/log/audit; do
        [[ -e $p ]] || continue
        if actual=$(findmnt -no TARGET,OPTIONS -T "$p" 2>/dev/null); then say "MOUNT   $p via $actual"; else finding "Cannot resolve mount for $p"; fi
    done
    finding 'Review mount flags, bootloader access, kernel command line, USB/removable media, IPv6 and network role with platform owner'
    finding 'Review su/PAM authorization, password aging, privileged group membership and remote account sources'
    say 'TOOLS   Legacy chkrootkit automation retired. Review site detection coverage and last successful alert delivery.'
}
# Inventory has three columns: installed binary package, installed version, base name.
# Individual v1 tasks. A choice displays its scope before any change.
PLATFORM_ROWS=(
    'ipv6|Disable IPv6 at the next boot'
    'modules|Choose kernel modules to block at next boot'
    'usb-storage|Block USB mass storage at next boot'
    'ufw|Install and enable UFW; retain existing rules'
    'apparmor|Install AppArmor and enforce selected profiles'
    'chrony|Install and enable Chrony time synchronization'
    'chkrootkit|Install and schedule a daily rootkit check'
    'root-login|Lock the root password and deny root SSH login'
    'restrict-su|Restrict su to wheel or sudo members'
    'grub|Protect grub.cfg and enable boot-time auditing'
    'enroll-otp|Enroll the invoking sudo user with Google Authenticator'
    'misc|Configure login banners, MOTD, journal and core limits'
    'lynis|Install Lynis and run a local system audit'
)

platform_description() {
    local row
    for row in "${PLATFORM_ROWS[@]}"; do
        if [[ ${row%%|*} == "$PLATFORM" ]]; then printf '%s\n' "${row#*|}"; return 0; fi
    done
    return 1
}

platform_install() {
    local pkg status
    local -a needed=()
    for pkg in "$@"; do
        status=$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null) || status=
        [[ $status == installed ]] || needed+=("$pkg")
    done
    (( ${#needed[@]} )) || return 0
    apt-get -s install --no-install-recommends -- "${needed[@]}" || return 1
    printf 'Type INSTALL to accept this package plan: '
    local reply
    read -r reply && [[ $reply == INSTALL ]] || return 1
    apt-get -o APT::Get::Assume-Yes=false install --no-install-recommends -- "${needed[@]}"
}

platform_modules() {
    local module content='' selected
    local -a rows=() modules
    if [[ $PLATFORM == usb-storage ]]; then modules=(usb_storage)
    else
        for module in cramfs dccp firewire_core firewire_ohci floppy freevxfs hfs hfsplus i2c_piix4 jffs2 joydev pcspkr psmouse rds sctp squashfs tipc udf vfat; do
            if [[ -d /sys/module/$module ]]; then rows+=("$module|Currently loaded")
            else rows+=("$module|Not currently loaded"); fi
        done
        pick_rows 'Block modules at next boot' multi '' "${rows[@]}" || return $?
        IFS=, read -ra modules <<< "$PICKED"
    fi
    for module in "${modules[@]}"; do
        content+="blacklist $module"$'\n'"install $module /bin/false"$'\n'
    done
    selected=/etc/modprobe.d/91-cis-"$PLATFORM".conf
    have update-initramfs && record rebuild initramfs - &&
        write_config "$selected" 644 "$content" && update-initramfs -u
}

platform_ufw() {
    local ports entry status
    # An inactive firewall can cut off an SSH session before new rules are verified.
    if [[ $(tty) != /dev/tty[0-9]* && $(tty) != /dev/ttyS* && $(tty) != /dev/hvc* ]]; then
        fail 'Enable the firewall from the local or VM console. For remote SSH allowances use Configure access.'; return 1
    fi
    platform_install ufw || return 1
    status=$(ufw status) || return 1
    ports=$(live_ports) || ports=''
    printf 'Detected SSH ports: %s\nAdditional allowed ports (e.g. 22/tcp 443/tcp, or blank): ' "${ports:-none verified}"
    local extras; read -r extras || return 1
    local -a rules; read -ra rules <<< "$extras"
    for entry in "${rules[@]}"; do
        [[ $entry =~ ^([1-9][0-9]{0,4})/(tcp|udp)$ && ${BASH_REMATCH[1]} -le 65535 ]] || return 1
    done
    for entry in /etc/ufw/user.rules /etc/ufw/user6.rules /etc/default/ufw /etc/ufw/ufw.conf; do snapshot file "$entry" || return 1; done
    if grep -Fxq 'Status: inactive' <<< "$status"; then record firewall previous inactive || return 1
    elif grep -Fxq 'Status: active' <<< "$status"; then record firewall previous active || return 1
    else return 1; fi
    while read -r entry; do [[ -z $entry ]] || ufw allow "$entry/tcp" || return 1; done <<< "$ports"
    for entry in "${rules[@]}"; do ufw allow "$entry" || return 1; done
    ufw default deny incoming && ufw default allow outgoing && ufw logging on && ufw --force enable && ufw status verbose
}

platform_run() {
    local content path reply admin=${SUDO_USER:-} status profile desc home mode
    local -a rows profiles
    desc=$(platform_description) || return 2
    say "PLAN    $desc"
    [[ $MODE == apply ]] || return 0
    [[ -t 0 && -t 1 ]] || { fail 'Platform changes require an interactive terminal'; return 1; }
    printf 'Type APPLY to continue: '
    if ! read -r reply || [[ $reply != APPLY ]]; then say Cancelled; return 0; fi
    new_run || return 1
    case $PLATFORM in
        ipv6)
            write_config /etc/sysctl.d/91-cis-ipv6.conf 644 $'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\nnet.ipv6.conf.lo.disable_ipv6 = 1' ;;
        modules|usb-storage) platform_modules ;;
        ufw) platform_ufw ;;
        chrony) platform_install chrony && track_timer chrony.service && chronyc tracking ;;
        apparmor)
            platform_install apparmor apparmor-utils && systemctl enable --now apparmor.service || return 1
            rows=()
            for path in /etc/apparmor.d/*; do
                [[ -f $path && ! -L $path ]] || continue
                profile=${path##*/}
                [[ $profile =~ ^[[:alnum:]_.-]+$ && $profile != *.dpkg-* && $profile != *.bak ]] || continue
                apparmor_parser -N "$path" 2>/dev/null | grep . >/dev/null && rows+=("$profile|Enforce packaged profile")
            done
            (( ${#rows[@]} )) || { finding 'No loadable AppArmor profiles found'; return 0; }
            pick_rows 'AppArmor profiles to enforce' multi '' "${rows[@]}" || return $?
            IFS=, read -ra profiles <<< "$PICKED"
            for profile in "${profiles[@]}"; do aa-enforce "/etc/apparmor.d/$profile" || return 1; done
            aa-status ;;
        chkrootkit)
            platform_install chkrootkit || return 1
            if [[ -f /etc/chkrootkit/chkrootkit.conf && -x /etc/cron.daily/chkrootkit ]]; then
                path=/etc/chkrootkit/chkrootkit.conf
                content=$(sed '/^[[:space:]]*RUN_DAILY=/d' "$path") || return 1
                write_config "$path" 640 "$content"$'\nRUN_DAILY="true"' || return 1
                finding 'Verify cron is active and chkrootkit alerts reach the administrator'
            elif systemctl cat chkrootkit.timer >/dev/null 2>&1; then track_timer chkrootkit.timer
            else fail 'No packaged chkrootkit timer or daily cron entry was found'; return 1; fi ;;
        root-login)
            [[ -n $admin && $admin != root ]] && id -Gn "$admin" | tr ' ' '\n' | grep -Fxq sudo &&
                visudo -c >/dev/null && sudo -l -U "$admin" >/dev/null && sshd -t || return 1
            path=/etc/ssh/sshd_config.d/00-cis-no-root.conf
            record reload ssh - && write_config "$path" 600 'PermitRootLogin no' && sshd -t &&
                sshd -T | grep -Fx 'permitrootlogin no' >/dev/null && systemctl reload ssh.service || return 1
            status=$(passwd -S root) || return 1
            case $status in 'root L '*) ;; 'root P '*) passwd -l root ;; *) fail 'Review local root account status'; return 1 ;; esac ;;
        restrict-su)
            [[ -n $admin && $admin != root ]] && id -Gn "$admin" | tr ' ' '\n' | grep -Fxq sudo || return 1
            pick_rows 'Group permitted to use su' single '' 'wheel|Create if absent and add the invoking administrator' 'sudo|Use existing sudo members' || return $?
            local group=sudo
            if [[ $PICKED == 1 ]]; then
                group=wheel
                getent group wheel >/dev/null || groupadd --system wheel || return 1
                usermod -aG wheel "$admin" || return 1
            fi
            path=/etc/pam.d/su
            [[ -f $path ]] && find /lib /usr/lib -name pam_wheel.so -print 2>/dev/null | grep . >/dev/null || return 1
            content=$(awk '!/^auth required pam_wheel\.so use_uid group=(sudo|wheel)$/' "$path") || return 1
            write_config "$path" 644 "auth required pam_wheel.so use_uid group=$group"$'\n'"$content" ;;
        grub)
            [[ -f /boot/grub/grub.cfg ]] && have update-grub || return 1
            snapshot file /boot/grub/grub.cfg &&
                write_config /etc/default/grub.d/91-cis-audit.cfg 644 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1"' &&
                update-grub && chown root:root /boot/grub/grub.cfg && chmod 600 /boot/grub/grub.cfg ;;
        enroll-otp)
            [[ -n $admin && $admin != root ]] || { fail 'Run with sudo from the account to enroll'; return 1; }
            home=$(getent passwd "$admin" | cut -d: -f6) || return 1
            [[ $home == /* && ! -e $home/.google_authenticator && ! -L $home/.google_authenticator ]] ||
                { fail 'Existing or unknown enrollment; inspect it before rotating credentials'; return 1; }
            platform_install libpam-google-authenticator && sudo -H -u "$admin" -- google-authenticator ;;
        misc)
            for path in /etc/issue /etc/issue.net; do write_config "$path" 644 'Authorized access only.' || return 1; done
            for path in /etc/pam.d/login /etc/pam.d/sshd; do
                [[ -f $path ]] || continue
                content=$(sed -E '/^[[:space:]]*session[[:space:]].*pam_motd\.so/s/^/# /' "$path") || return 1
                mode=$(stat -c %a "$path") || return 1
                write_config "$path" "$mode" "$content" || return 1
            done
            if [[ ! -d /etc/systemd/journald.conf.d ]]; then mkdir -m 755 /etc/systemd/journald.conf.d || return 1; fi
            record reload journald - && write_config /etc/systemd/journald.conf.d/91-cis.conf 644 $'[Journal]\nStorage=persistent' &&
                write_config /etc/security/limits.d/91-cis-core.conf 644 $'* soft core 0\n* hard core 0' &&
                systemctl restart systemd-journald && journalctl --flush ;;
        lynis) platform_install lynis && lynis audit system ;;
    esac
}

cleanup_inventory() {
    dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\t${Version}\t${Package}\n' |
        awk -F '\t' '$1=="installed" {print $2 "\t" $3 "\t" $4}'
}

cleanup_candidates() {
    local inventory simulated native
    inventory=$(cleanup_inventory) || return 1
    if [[ $ACTION == remove-legacy ]]; then
        awk -F '\t' '$3 ~ /^(telnetd|nis|yp-tools|rsh-client|rsh-redone-client|xinetd)$/ {print $1 "|" $2}' <<< "$inventory"
    else
        native=$(dpkg --print-architecture) || return 1
        simulated=$(apt-get -s autoremove) || return 1
        # Match APT's exact package identity, including architecture where present.
        awk -F '\t' -v native="$native" 'NR==FNR {
                ver[$1]=$2; if ($1 == $3 ":" native) ver[$3]=$2; next
            }
            {split($0,a," "); if (a[1]=="Remv" && a[2] in ver) print a[2] "|" ver[a[2]]}' \
            <(printf '%s\n' "$inventory") <(printf '%s\n' "$simulated")
    fi
}

cleanup_packages() {
    local candidates row selected='' plan reply again rc
    local -a rows pkgs command
    candidates=$(cleanup_candidates) || return 1
    if [[ -z $candidates ]]; then say 'No installed cleanup candidates in this category.'; return 0; fi
    mapfile -t rows <<< "$candidates"
    pkgs=()
    if [[ $CLEANUP_SELECTION == manual ]]; then
        [[ -t 0 && -t 1 ]] || { die_usage 'Manual package selection requires a terminal'; return 2; }
        pick_rows 'Packages to remove  /  installed version' multi '' "${rows[@]}" || {
            rc=$?; if (( rc == 10 )); then say 'Cancelled'; return 0; fi; return "$rc"; }
        selected=$PICKED
    fi
    for row in "${rows[@]}"; do
        row=${row%%|*}
        if [[ $CLEANUP_SELECTION == auto || ,$selected, == *,"$row",* ]]; then pkgs+=("$row"); fi
    done
    (( ${#pkgs[@]} )) || { say 'No packages selected.'; return 0; }
    command=(apt-get -o APT::Get::AutomaticRemove=false -o APT::Get::Assume-Yes=false)
    if [[ $ACTION == remove-legacy ]]; then command+=(purge); else command+=(remove); fi
    command+=(-- "${pkgs[@]}")
    plan=$("${command[0]}" -s "${command[@]:1}") || return 1
    printf '\nAPT removal preview\n%s\n' "$plan"
    [[ $MODE == apply ]] || return 0
    [[ -t 0 && -t 1 ]] || { fail 'Package removal requires a terminal'; return 1; }
    printf 'Type REMOVE to apply this APT plan: '
    if ! read -r reply || [[ $reply != REMOVE ]]; then say 'Cancelled'; return 0; fi
    again=$("${command[0]}" -s "${command[@]:1}") || return 1
    [[ $again == "$plan" ]] || { fail 'The APT plan changed. Review a fresh preview.'; return 1; }
    NEEDRESTART_SUSPEND=1 "${command[@]}"
}

packages() {
    local -a args
    local reply plan
    if [[ $ACTION == install-tools ]]; then
        args=(install --no-install-recommends dialog auditd needrestart aide aide-common
            clamav clamav-freshclam apparmor apparmor-utils unattended-upgrades
            cracklib-runtime wamerican libpam-pwquality libpwquality-tools lynis)
        if systemctl is-active --quiet crowdsec-firewall-bouncer.service 2>/dev/null; then
            finding 'Keeping the active host CrowdSec firewall bouncer. Verify its SSH decisions and enforcement'
        else args+=(fail2ban python3-systemd); fi
        if [[ $OS_ID == debian ]]; then args+=(debian-security-support); fi
    else args=(--with-new-pkgs upgrade); fi
    [[ -t 0 && -t 1 ]] || { fail 'Package transactions require an interactive terminal'; return 1; }
    printf 'Refresh APT indices and simulate the package transaction? [y/N] '
    if ! read -r reply || [[ $reply != y && $reply != Y ]]; then say 'Cancelled'; return 0; fi
    apt-get update || return 1
    plan=$(apt-get --simulate --no-remove "${args[@]}") || return 1
    say "$plan"
    printf 'Apply this package transaction? Maintainer scripts may restart services. Recover packages separately. [y/N] '
    if ! read -r reply || [[ $reply != y && $reply != Y ]]; then say 'Cancelled'; return 0; fi
    NEEDRESTART_SUSPEND=1 apt-get --no-remove "${args[@]}" || return 1
    if [[ $ACTION == install-tools ]]; then verify_password_checker || return 1; fi
    plan=$(dpkg --audit) || return 1
    if [[ -n $plan ]]; then finding "Incomplete package state: $plan"; fi
    plan=$(apt-get --simulate --no-remove --with-new-pkgs upgrade) || return 1
    if grep -Eq '^Inst |[1-9][0-9]* not upgraded' <<< "$plan"; then finding "Pending or held upgrades: $plan"; fi
    say "KERNEL  Running $(uname -r)"
    if have needrestart; then
        needrestart -b -r l || finding 'Review needrestart kernel and service status'
    else finding 'Install needrestart or compare running kernel and services with updated packages'; fi
    [[ ! -e /run/reboot-required ]] || finding 'Reboot requested by a package maintainer'
}
init_aide() {
    local p baseline=/var/lib/aide/aide.db output=/var/lib/aide/aide.db.new
    if ! have aideinit || ! trusted_dir /var/lib/aide; then finding 'Install and configure packaged AIDE tooling first'; return 0; fi
    for p in "$baseline" "$output" "$baseline.gz" "$output.gz"; do
        [[ ! -e $p && ! -L $p ]] || { fail "Existing AIDE file $p; initialization refused"; return 1; }
    done
    new_run && record baseline "$baseline" initialized || return 1
    # Pass canonical database/output explicitly. Never force replacement of an existing database.
    aideinit -d "$baseline" -o "$output" || return 1
    if [[ ! -s $baseline && -s $output && ! -L $output ]]; then
        ln -- "$output" "$baseline" && rm -- "$output" || return 1
    fi
    [[ -s $baseline && ! -L $baseline ]] || return 1
    say "Initialized $baseline. Preserve an independently protected copy."
    finding 'Verify the packaged cron or timer schedule with --apply --controls aide after approving the baseline'
}
run_controls() {
    local name before
    for name in sysctl permissions auditd fail2ban pwquality updates clamav aide; do
        if [[ $MODE == apply ]] && ! chosen "$name"; then continue; fi
        before=$FINDINGS
        if terminal_style; then
            printf '\n%s  %s%s\n  %-9s | %s\n' "$UI_CYAN" "${name^^}" "$UI_RESET" STATUS DETAIL
        else say "CHECK   $name"; fi
        if [[ $MODE != apply ]]; then start_animation "Checking $name"; fi
        "control_$name" || { fail "$name inspection or configuration failed"; return 1; }
        stop_animation
        if terminal_style && (( FINDINGS == before )); then result_row PASS "Completed $name checks with no findings"; fi
    done
}
# Each row is label|description. Single-choice lists return the highlighted index.
# Checklists return a comma-separated list of checked labels.
dialog_rows() {
    local title=$1 kind=$2 initial=$3
    shift 3
    local -a rows=("$@") items opts
    local row tag detail output code i state all=0
    while :; do
        items=(); opts=(--backtitle 'AUREUM  /  CIS HARDENING' --title "$title"
                        --clear --output-fd 3 --cancel-label Back)
        for i in "${!rows[@]}"; do
            row=${rows[i]}; tag=${row%%|*}; detail=${row#*|}
            if [[ $kind == multi ]]; then
                state=off
                if (( all )) || [[ ,$initial, == *,"$tag",* ]]; then state=on; fi
                items+=("$tag" "$detail" "$state")
            else
                items+=("$((i+1))" "$tag  |  $detail")
            fi
        done
        if [[ $kind == multi ]]; then
            opts+=(--extra-button --extra-label 'Select all' --separate-output --checklist
                   'Space toggles a row. Select all checks every row for further editing.' 0 0 0)
        else opts+=(--menu 'Use the arrow keys to move and Enter to choose.' 0 0 0); fi
        code=0
        output=$(LC_ALL="${menu_locale:-C}" dialog "${opts[@]}" "${items[@]}" 3>&1 1>&2) || code=$?
        case $code in
            0) [[ -n $output ]] || return 10
               PICKED=${output//$'\n'/,}; return 0 ;;
            3) all=1 ;;
            1|255) return 10 ;;
            *) return 2 ;;
        esac
    done
}

pick_rows() {
    if have dialog; then dialog_rows "$@"; return $?; fi
    local title=$1 kind=$2 initial=$3
    shift 3
    local -a rows=("$@") marks=()
    local idx=0 key seq digits='' i row label desc number focus pointer mark checked result cols
    local message=''
    for row in "${rows[@]}"; do
        label=${row%%|*}
        if [[ ,$initial, == *,"$label",* ]]; then marks+=(1); else marks+=(0); fi
    done
    while :; do
        printf '\e[H\e[2J%sAUREUM  /  CIS HARDENING%s   v%s\n\n%s\n' "$UI_CYAN" "$UI_RESET" "$VERSION" "$title"
        cols=${COLUMNS:-80}
        [[ $cols =~ ^[0-9]{1,3}$ ]] || cols=80
        if (( cols >= 62 )); then
            printf '     #  %-29s | %s\n' OPTION DETAILS
        else printf '     #  OPTION\n'; fi
        printf '%s\n' '  ---------------------------------------'
        for i in "${!rows[@]}"; do
            row=${rows[i]}; label=${row%%|*}; desc=${row#*|}
            focus=''; pointer=' '; mark=''
            if (( i == idx )); then focus=$UI_FOCUS; pointer=$UI_FOCUS_MARK; fi
            if [[ $kind == multi ]]; then
                if (( marks[i] )); then mark="[x] "; else mark="[ ] "; fi
            fi
            number=$((i+1))
            [[ $kind != home || $label != Exit ]] || number=0
            printf '%s %s %2d  ' "$focus" "$pointer" "$number"
            if (( cols >= 62 )); then printf '%-29s | %s' "$mark$label" "$desc"
            else printf '%s%s' "$mark" "$label"; fi
            printf '%s\n' "$UI_RESET"
        done
        printf '\n%sUp/Down%s move   ' "$UI_CYAN" "$UI_RESET"
        if [[ $kind == multi ]]; then printf 'Space toggle   a select all   Enter accept'
        else printf 'Space/Enter select'; fi
        printf '   q back\n%s%s%s%s' "$UI_AMBER" "$message" "$UI_RESET" "$digits"
        IFS= read -rsn1 key || return 2
        case $key in
            $'\e')
                IFS= read -rsn1 -t 0.3 seq || continue
                [[ $seq == '[' || $seq == O ]] || continue
                IFS= read -rsn1 -t 0.3 seq || continue
                case $seq in
                    A) idx=$(((idx+${#rows[@]}-1)%${#rows[@]})) ;;
                    B) idx=$(((idx+1)%${#rows[@]})) ;;
                esac
                digits=''; message='' ;;
            [0-9]) if (( ${#digits} < 2 )); then digits+=$key; fi ;;
            a|A) if [[ $kind == multi ]]; then for i in "${!marks[@]}"; do marks[i]=1; done; fi ;;
            q|Q) return 10 ;;
            ' '|'')
                if [[ -n $digits ]]; then
                    number=$((10#$digits)); digits=''
                    if [[ $kind == home && $number == 0 ]]; then number=${#rows[@]}; fi
                    if (( number < 1 || number > ${#rows[@]} )); then message='Choose a listed row. '; continue; fi
                    idx=$((number-1))
                fi
                if [[ $kind == multi ]]; then
                    if [[ $key == ' ' ]]; then marks[idx]=$((1-marks[idx])); message=''; continue; fi
                    result=''
                    for checked in "${!rows[@]}"; do
                        (( marks[checked] )) || continue
                        result+=${result:+,}${rows[checked]%%|*}
                    done
                    if [[ -z $result ]]; then message='Select at least one control. '; continue; fi
                    PICKED=$result
                else PICKED=$((idx+1)); fi
                printf '\n'; return 0 ;;
        esac
    done
}

MENU_ROWS=(
    'Audit this host|Inspect current settings'
    'Preview hardening plan|Read-only inspection'
    'Apply host controls|Change selected settings'
    'Configure access|SSH, MFA or firewall'
    'Password aging|Named local accounts'
    'Install security tools|Preview packages first'
    'Upgrade packages|Preview upgrades first'
    'Initialize AIDE|Create integrity baseline'
    'Restore a run|Recover tracked settings'
    'Confirm SSH access|Use a second session'
    'Help|Commands and exit codes'
    'Remove legacy packages|Installed legacy software'
    'Remove unused dependencies|APT autoremove candidates'
    'Additional v1 controls|Network, devices, boot, services and accounts'
    'Exit|Close menu'
)

render_menu() {
    local i n row
    printf '\nAUREUM CIS HARDENING\n  #  %-29s | %s\n' OPERATION DETAILS
    for i in "${!MENU_ROWS[@]}"; do
        n=$(((i+1)%${#MENU_ROWS[@]})); row=${MENU_ROWS[i]}
        printf '%3d  %-29s | %s\n' "$n" "${row%%|*}" "${row#*|}"
    done
}
# Interactive menu builds the same validated arguments as the non-interactive CLI.
interactive_menu() {
    local choice role controls access admin source users mode run_id confirm
    MENU_ARGS=()
    while :; do
        if [[ -t 0 ]] && terminal_style; then
            pick_rows 'OPERATIONS' home '' "${MENU_ROWS[@]}" || return $?
            choice=$((PICKED % ${#MENU_ROWS[@]}))
        else
            render_menu
            read -r -p 'Choice: ' choice || return 2
        fi
        if [[ $choice =~ ^([1-9]|1[0-4])$ ]]; then
            local row=${MENU_ROWS[choice-1]}
            printf '\n  %-29s | %s\n\n' "${row%%|*}" "${row#*|}"
        fi
        case $choice in
            1) MENU_ARGS=(--audit); return 0 ;;
            2|3)
                if [[ -t 0 ]] && terminal_style; then
                    pick_rows 'HOST ROLE' single '' 'server|Endpoint or application host' 'router|Forwards network traffic' || { [[ $? == 10 ]] && continue; return 2; }
                    if [[ $PICKED == 1 ]]; then role=server; else role=router; fi
                    pick_rows 'HOST CONTROLS' multi sysctl,permissions \
                        'sysctl|Kernel and network settings' 'permissions|File ownership and modes' \
                        'auditd|System audit rules' 'fail2ban|SSH jail' 'pwquality|Password quality' \
                        'updates|Security update schedule' 'clamav|Malware scanning' 'aide|File integrity checks' || { [[ $? == 10 ]] && continue; return 2; }
                    controls=$PICKED
                else
                    read -r -p 'Host role [server/router] (server): ' role || return 2
                    printf '%s\n' 'Available controls: sysctl, permissions, auditd, fail2ban, pwquality, updates, clamav, aide.'
                    read -r -p 'Comma-separated controls (sysctl,permissions): ' controls || return 2
                    role=${role:-server}
                    controls=${controls:-sysctl,permissions}
                fi
                if [[ $choice == 2 ]]; then
                    MENU_ARGS=(--dry-run --role "$role" --controls "$controls")
                else
                    printf 'Apply controls %s to the %s host. Review backups and console access first.\n' "$controls" "$role"
                    read -r -p 'Type APPLY to proceed: ' confirm || return 2
                    [[ $confirm == APPLY ]] || continue
                    MENU_ARGS=(--apply --role "$role" --controls "$controls")
                fi
                return 0 ;;
            4)
                if [[ -t 0 ]] && terminal_style; then
                    pick_rows 'ACCESS POLICY' single '' 'ssh|Key-only access' 'mfa|Enrolled SSH users' 'firewall|Allow management source' || { [[ $? == 10 ]] && continue; return 2; }
                    local options=(ssh mfa firewall)
                    access=${options[PICKED-1]}
                else read -r -p 'Access change [ssh/mfa/firewall]: ' access || return 2; fi
                read -r -p 'Non-root sudo administrator: ' admin || return 2
                MENU_ARGS=(--apply --access "$access" --admin "$admin")
                if [[ $access == firewall ]]; then
                    read -r -p 'Management source CIDR: ' source || return 2
                    MENU_ARGS+=(--source "$source")
                fi
                printf '%s\n' 'Access changes require a live SSH administrator session and a second session to confirm.'
                read -r -p 'Type APPLY to proceed: ' confirm || return 2
                [[ $confirm == APPLY ]] || continue
                return 0 ;;
            5)
                if [[ -t 0 ]] && terminal_style; then
                    pick_rows 'PASSWORD AGING' single '' 'dry-run|Preview account changes' 'apply|Change maximum age' || { [[ $? == 10 ]] && continue; return 2; }
                    local options=(dry-run apply)
                    mode=${options[PICKED-1]}
                else read -r -p 'Mode [dry-run/apply] (dry-run): ' mode || return 2; fi
                read -r -p 'Local human accounts, comma separated: ' users || return 2
                mode=${mode:-dry-run}
                case $mode in dry-run|apply) ;; *) say 'Choose dry-run or apply.'; continue ;; esac
                MENU_ARGS=("--$mode" --password-expiry-days 90 --users "$users")
                if [[ $mode == apply ]]; then
                    printf '%s\n' 'A password older than 90 days may become due immediately. Review MFA paths first.'
                    read -r -p 'Type APPLY to proceed: ' confirm || return 2
                    [[ $confirm == APPLY ]] || continue
                fi
                return 0 ;;
            6|7|8)
                case $choice in
                    6) MENU_ARGS=(--apply --install-tools) ;;
                    7) MENU_ARGS=(--apply --upgrade) ;;
                    8) MENU_ARGS=(--apply --init-aide) ;;
                esac
                printf 'Selected %s. Package operations have no package rollback; AIDE baselines are retained.\n' "${MENU_ARGS[1]}"
                read -r -p 'Type APPLY to proceed: ' confirm || return 2
                [[ $confirm == APPLY ]] || continue
                return 0 ;;
            9|10)
                read -r -p 'Recorded run ID: ' run_id || return 2
                if [[ $choice == 9 ]]; then
                    MENU_ARGS=(--restore "$run_id")
                    read -r -p 'Type RESTORE to proceed: ' confirm || return 2
                    [[ $confirm == RESTORE ]] || continue
                else
                    MENU_ARGS=(--confirm-access "$run_id")
                fi
                return 0 ;;
            14)
                pick_rows 'Additional hardening controls' single '' "${PLATFORM_ROWS[@]}" || { [[ $? == 10 ]] && continue; return 2; }
                local task=${PLATFORM_ROWS[PICKED-1]%%|*}
                MENU_ARGS=(--apply --platform "$task"); return 0 ;;
            11) usage ;;
            12|13)
                local category=remove-legacy
                [[ $choice != 13 ]] || category=remove-unused
                pick_rows 'Package selection' single '' 'Auto|Select all category candidates' 'Manual|Choose individual packages or select all' || { [[ $? == 10 ]] && continue; return 2; }
                if [[ $PICKED == 1 ]]; then mode=auto; else mode=manual; fi
                MENU_ARGS=(--apply "--$category" "$mode"); return 0 ;;
            0) return 10 ;;
            *) printf '%s\n' 'Choose a listed number.' ;;
        esac
    done
}

main() {
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    local menu_locale=${menu_locale:-${LC_ALL:-${LC_CTYPE:-${LANG:-C}}}}
    palette
    export PATH LC_ALL=C
    unset CDPATH
    set -o pipefail
    local result=0 legacy pending
    parse "$@" || result=$?
    if ((result == 10)); then return 0; fi
    ((result == 0)) || return "$result"
    if [[ -t 0 && -t 1 ]] && { (( $# == 0 )) || [[ $# == 1 && $1 == --no-animation ]]; }; then
        INTERACTIVE=1
    fi
    if ((INTERACTIVE)); then
        [[ -t 0 && -t 1 ]] || { die_usage 'Interactive mode requires a terminal'; return 2; }
        while :; do
            result=0
            interactive_menu || result=$?
            if ((result == 10)); then return 0; fi
            ((result == 0)) || return "$result"
            ((ANIMATION)) || MENU_ARGS+=(--no-animation)
            # Each operation gets fresh counters, traps and transaction state.
            ( INTERACTIVE=0; main "${MENU_ARGS[@]}" ) || result=$?
            case $result in
                0) result_row DONE 'Operation complete.' ;;
                3) result_row REVIEW 'See findings above.' ;;
                130|143) return "$result" ;;
                *) result_row ERROR "Operation stopped (exit $result). See detail above." ;;
            esac
            read -r -p 'Press Enter to return to the menu: ' || return 0
        done
    fi
    preflight || return $?
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    say "Aureum CIS Hardening $VERSION | mode=$MODE | role=$ROLE"
    legacy=$(legacy_paths) || return 1
    if [[ -n $legacy ]]; then
        finding "Legacy v1 configuration. Compare against original backups before migrating:
$legacy"
        if [[ $MODE == apply ]]; then fail 'Reconcile v1 drop-ins/managed blocks, then repeat dry-run'; return 1; fi
    fi
    if [[ $MODE == audit || $MODE == dry-run ]] && [[ $ACTION != restore && $ACTION != confirm-access ]]; then
        if [[ $MODE == dry-run ]]; then say "PLAN    role=$ROLE controls=$CONTROLS operation=${ACTION:-baseline} access=${ACCESS:-none}; no changes"; fi
        if [[ $ACTION == remove-legacy || $ACTION == remove-unused ]]; then cleanup_packages || return $?
        elif [[ $ACTION == platform ]]; then platform_run || return $?
        elif [[ $ACTION == aging ]]; then age_accounts || return 1
        else run_controls && host_audit || return 1; fi
    else
        umask 077
        secure_state || { fail 'Cannot open protected transaction state'; return 1; }
        case $ACTION in
            restore) restore_run || { fail "Restore incomplete: $RUN_ID"; return 1; }; return 0 ;;
            confirm-access) confirm_access || { fail "Could not confirm access for $RUN_ID; check pending recovery state"; return 1; }; return 0 ;;
        esac
        for pending in "$STATE"/*/pending "$STATE"/*/in-progress; do
            [[ ! -e $pending ]] || { fail "Finish or restore pending transaction at $pending"; return 1; }
        done
        case $ACTION in
            access) access_transaction || {
                if [[ -n $RUN && -e $RUN/pending ]]; then restore_run || fail "Automatic restore incomplete: $RUN_ID"; fi
                fail 'Access transaction failed'; return 1; } ;;
            aging) if ! age_accounts; then
                    if [[ -n $RUN ]]; then restore_run || fail "Automatic restore incomplete: $RUN_ID"; fi
                    fail 'Password aging operation failed'; return 1
                fi
                [[ -z $RUN ]] || rm -f -- "$RUN/in-progress" || return 1 ;;
            platform)
                local task_rc=0
                platform_run || task_rc=$?
                if (( task_rc != 0 )); then
                    if [[ -n $RUN ]]; then restore_run || { fail "Restore incomplete: $RUN_ID"; return 1; }; fi
                    if (( task_rc == 10 )); then say Cancelled; return 0; fi
                    fail "Platform task stopped: $PLATFORM"; return 1
                fi
                [[ -z $RUN ]] || rm -f -- "$RUN/in-progress" || return 1 ;;
            remove-legacy|remove-unused) cleanup_packages || return $? ;;
            install-tools|upgrade) packages || { fail 'Package operation failed'; return 1; } ;;
            init-aide) init_aide || { fail 'AIDE initialization failed'; return 1; }
                [[ -z $RUN ]] || rm -f -- "$RUN/in-progress" || return 1 ;;
            '') new_run || return 1
                if ! run_controls; then
                    restore_run || fail "Automatic restore incomplete: $RUN_ID"
                    return 1
                fi
                rm -f -- "$RUN/in-progress" || return 1 ;;
        esac
    fi
    if terminal_style; then
        printf '\n%s  RUN SUMMARY%s\n  %-12s | %-8s | %s\n  %-12s | %-8s | %s\n' "$UI_CYAN" "$UI_RESET" MODE REVIEWS ERRORS "$MODE" "$FINDINGS" "$FAILURES"
    else say "RESULT  failures=$FAILURES review=$FINDINGS"; fi
    (( FAILURES == 0 )) || return 1
    (( FINDINGS == 0 )) || return 3
    return 0
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; exit $?; fi
 /etc/pam.d/sshd) == 1 ]] ||
                { fail 'Review the SSH PAM stack and OTP enrollment before enabling MFA'; return 1; }
            pam_candidate=$(sed -E 's/^[[:space:]]*@include[[:space:]]+common-auth[[:space:]]*$/auth required pam_google_authenticator.so/' /etc/pam.d/sshd) || return 1
            TMPFILE=$(mktemp "$STATE/.pam-preview.XXXXXXXX") || return 1
            printf '%s\n' "$pam_candidate" > "$TMPFILE" && mfa_ready "$TMPFILE" || {
                fail 'Every explicit AllowUsers account needs verified key and OTP enrollment, and a supported PAM stack'; return 1; }
            rm -- "$TMPFILE" || return 1
            TMPFILE=''
            printf 'Replace the SSH password PAM include with required OTP under watchdog protection? Type MFA: '
            read -r reply && [[ $reply == MFA ]] || return 1
        fi
    fi
    new_run && printf '%s\n' "$ADMIN" > "$RUN/admin" && printf '%s\n' "$ACCESS" > "$RUN/access" || return 1
    if [[ $ACCESS == firewall ]]; then
        snapshot file /etc/ufw/user.rules && snapshot file /etc/ufw/user6.rules && record reload ufw - || return 1
    else
        snapshot file "$SSH_FILE" && record reload ssh - || return 1
    fi
    arm_watchdog || { fail "Could not arm rollback. Inspect $RUN"; return 1; }
    if [[ $ACCESS == firewall ]]; then
        for port in $ports; do ufw allow proto tcp from "$SOURCE" to any port "$port" || return 1; done
        ufw status numbered || return 1
    else
        auth=publickey
        content='PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
LoginGraceTime 60
MaxAuthTries 4'
        if [[ $ACCESS == mfa ]]; then
            auth=publickey,keyboard-interactive:pam
            content+=$'\nUsePAM yes\nKbdInteractiveAuthentication yes'
        fi
        write_config "$SSH_FILE" 600 "$content
AuthenticationMethods $auth" && sshd -t && config=$(sshd -T -C "$ADMIN_CONTEXT") || return 1
        verify_ssh_policy "$config" "$auth" || return 1
        systemctl reload ssh.service && systemctl is-active --quiet ssh.service || return 1
    fi
    old_sessions=$(ss -Hntp state established) || return 1
    awk '{print $3, $4}' <<< "$old_sessions" > "$RUN/existing-sessions" || return 1
    printf '%s\n' "$SOURCE" > "$RUN/source" && touch "$RUN/ready" || return 1
    finding "Open a new SSH TCP connection as $ADMIN, then sudo $0 --confirm-access $RUN_ID within five minutes"
}
open_run() {
    RUN=$STATE/$RUN_ID
    trusted_dir "$RUN" && [[ $(stat -c %a "$RUN") == 700 && -f $RUN/manifest && ! -L $RUN/manifest && -f $RUN/runtime && ! -L $RUN/runtime ]]
}
confirm_access() {
    if ! open_run || [[ ! -f $RUN/pending || ! -f $RUN/ready ]] || ! read -r ADMIN < "$RUN/admin" || ! admin_session; then
        fail 'Confirmation requires the staged administrator and a real SSH connection'; return 1
    fi
    local result=0 auth config
    [[ -s $RUN/existing-sessions && -r $RUN/existing-sessions ]] && read -r ACCESS < "$RUN/access" || return 1
    grep -Fxq "$SESSION" "$RUN/existing-sessions" || result=$?
    case $result in 0) fail 'Open a new TCP connection, disabling SSH multiplexing'; return 1 ;; 1) ;; *) return 1 ;; esac
    if [[ $ACCESS == firewall ]]; then
        local peer port rule_dump
        peer=$(awk '{print $2}' <<< "$SESSION"); peer=${peer%:*}; peer=${peer#[}; peer=${peer%]}
        read -r SOURCE < "$RUN/source" || return 1
        python3 -I -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); a=getattr(a,"ipv4_mapped",None) or a; sys.exit(a not in ipaddress.ip_network(sys.argv[2]))' "$peer" "$SOURCE" ||
            { fail 'Confirm from inside the allowed management network'; return 1; }
        port=${SESSION%% *}; port=${port##*:}
        rule_dump=$(ufw show added) || return 1
        # UFW may canonicalize /32 and /128 networks to an individual address.
        python3 -I -c '
import ipaddress, shlex, sys
source, port = ipaddress.ip_network(sys.argv[1]), sys.argv[2]
for line in sys.stdin:
    fields = shlex.split(line)
    if fields[:2] != ["ufw", "allow"] or len(fields) != 10:
        continue
    pairs = dict(zip(fields[2::2], fields[3::2]))
    try:
        match = ipaddress.ip_network(pairs.get("from", "")) == source
    except ValueError:
        continue
    if match and pairs.get("to") == "any" and pairs.get("proto") == "tcp" and pairs.get("port") == port:
        sys.exit(0)
sys.exit(1)' "$SOURCE" "$port" <<< "$rule_dump" ||
            { fail 'Cannot verify the new source-specific UFW rule'; return 1; }
    elif [[ $ACCESS == ssh || $ACCESS == mfa ]]; then
        auth=publickey
        if [[ $ACCESS == mfa ]]; then auth=publickey,keyboard-interactive:pam; fi
        config=$(sshd -T -C "$ADMIN_CONTEXT") && verify_ssh_policy "$config" "$auth" || return 1
    else fail 'Unknown recorded access operation'; return 1; fi
    disarm_watchdog && touch "$RUN/confirmed" && rm -f -- "$RUN/in-progress" && say "Confirmed administrator access for $RUN_ID"
}
restore_files() {
    local kind path meta uid gid mode copy dir
    while IFS=$'\t' read -r kind path meta; do
        [[ -n $kind ]] || continue
        allowed_path "$path" && trusted_dir "$(dirname "$path")" && [[ ! -L $path ]] || return 1
        case $kind in
            absent) [[ ! -d $path ]] && rm -f -- "$path" || return 1 ;;
            meta) if [[ $path == /etc/sudoers.d ]]; then [[ -d $path ]] || return 1
                else [[ -f $path && $(stat -c %h "$path") == 1 ]] || return 1; fi
                IFS=: read -r uid gid mode <<< "$meta"
                [[ $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ && $mode =~ ^[0-7]{1,4}$ ]] &&
                    chown "$uid:$gid" "$path" && chmod "$mode" "$path" || return 1 ;;
            file) copy=$RUN/files/${path//\//_}
                [[ -f $copy && ! -L $copy ]] || return 1
                dir=$(dirname -- "$path") && TMPFILE=$(mktemp "$dir/.cis-restore.XXXXXXXX") &&
                    cp --preserve=all -- "$copy" "$TMPFILE" && mv -fT -- "$TMPFILE" "$path" || return 1
                TMPFILE= ;;
            *) return 1 ;;
        esac
    done < "$RUN/manifest"
}
finish_restore() {
    if [[ -s $STATE/latest && $(<"$STATE/latest") == "$RUN_ID" ]]; then
        if [[ -s $RUN/previous ]]; then
            cp -- "$RUN/previous" "$RUN/previous.tmp" && mv -fT "$RUN/previous.tmp" "$STATE/latest" || return 1
        else rm -f -- "$STATE/latest" || return 1; fi
    fi
    rm -f -- "$RUN/in-progress"
}
restore_run() {
    local kind key value enabled active loaded order
    open_run || { fail 'Unknown or unsafe recovery run'; return 1; }
    [[ ! -e $RUN/restored ]] || { finish_restore && say "Already restored $RUN_ID"; return $?; }
    if [[ -s $STATE/latest && $(<"$STATE/latest") != "$RUN_ID" ]]; then
        fail "Restore the newest run first: $(<"$STATE/latest")"; return 1
    fi
    # Quiesce/disable timers before removing unit files they depend upon.
    order=$(tac "$RUN/runtime") || return 1
    while IFS=$'\t' read -r kind key value; do
        [[ $kind == timer ]] || continue
        case $key in cis-clam-scan.timer|apt-daily.timer|apt-daily-upgrade.timer|dailyaidecheck.timer|chrony.service|chkrootkit.timer) ;; *) return 1 ;; esac
        IFS=: read -r enabled active <<< "$value"
        case $active in inactive) systemctl stop "$key" || return 1 ;; active) systemctl start "$key" || return 1 ;; *) return 1 ;; esac
        case $enabled in disabled) systemctl disable "$key" || return 1 ;; enabled) systemctl enable "$key" || return 1 ;; *) return 1 ;; esac
    done <<< "$order"
    if [[ -s $RUN/manifest ]]; then restore_files && systemctl daemon-reload || return 1; fi
    while IFS=$'\t' read -r kind key value; do
        case $kind in
            sysctl) [[ $key =~ ^(kernel|net|fs)\.[a-z0-9_.]+$ && $value =~ ^-?[0-9]+$ ]] && sysctl -q -w "$key=$value" || return 1 ;;
            watch)
                allowed_path "$key" && [[ $value == cis_identity ]] && loaded=$(auditctl -l) || return 1
                if grep -Fxq -- "-w $key -p wa -k cis_identity" <<< "$loaded"; then auditctl -W "$key" -p wa -k cis_identity || return 1; fi ;;
            reload) case $key in journald) systemctl restart systemd-journald || return 1 ;; ssh) sshd -t && systemctl reload ssh.service || return 1 ;;
                ufw) ufw reload || return 1 ;; fail2ban) fail2ban-client -t && fail2ban-client reload || return 1 ;;
                auditd) auditctl --signal reload || return 1 ;; *) return 1 ;; esac ;;
            rebuild) [[ $key == initramfs ]] && update-initramfs -u || return 1 ;;
            firewall) case $value in active) ufw --force enable && ufw reload || return 1 ;; inactive) ufw --force disable || return 1 ;; *) return 1 ;; esac ;;
            aging) restore_age "$key" "$value" || return 1 ;;
            baseline) say "Preserved integrity database $key; manage it separately from host configuration" ;;
            ''|timer) ;;
            *) return 1 ;;
        esac
    done <<< "$order"
    if [[ -e $RUN/pending ]]; then disarm_watchdog || return 1; fi
    touch "$RUN/restored" && finish_restore && say "Restored configuration and tracked runtime settings for $RUN_ID"
}

# Emit only non-secret local aging fields. Never move hashes into shell
# variables, logs or recovery records. Empty shadow aging fields mean unset.
aging_metadata() {
    local user=$1 entry uid home shell limits lo hi nss status
    [[ -r /etc/passwd && -r /etc/shadow && -r /etc/login.defs ]] || return 1
    entry=$(awk -F: -v u="$user" '$1==u {n++; print $3, $6, $7} END {exit n!=1}' /etc/passwd) || return 1
    read -r uid home shell <<< "$entry"
    limits=$(awk '$1=="UID_MIN" {lo=$2} $1=="UID_MAX" {hi=$2} END {print lo,hi}' /etc/login.defs) || return 1
    read -r lo hi <<< "$limits"
    [[ $uid =~ ^[0-9]+$ && $lo =~ ^[0-9]+$ && $hi =~ ^[0-9]+$ ]] || return 1
    awk -F: -v id="$uid" '$3==id {n++} END {exit n!=1}' /etc/passwd || return 1
    nss=$(getent passwd "$user" | cut -d: -f3) || return 1
    [[ $nss == "$uid" && $user != root && $uid -ne 0 ]] || return 1
    if (( uid < lo || uid > hi )) || [[ $home != /* || $shell == */nologin || $shell == */false ]] ||
        ! grep -Fxq "$shell" /etc/shells; then
        printf '%s system -1 -1 -1 -1 -1\n' "$uid"; return 0
    fi
    status=$(awk -F: -v u="$user" '
        $1==u {
            n++
            if ($2=="") lock="empty"
            else if ($2~/^[!*]/) lock="locked"
            else if ($2~/^\$/) lock="usable"
            else lock="unknown"
            printf "%s",lock
            for(i=3;i<=8;i++) {
                if(i==6) continue
                if($i!="" && $i!~/^(-1|0|[1-9][0-9]*)$/) bad=1
                printf " %s",($i=="" ? "-1" : $i)
            }
            print ""
        }
        END {exit n!=1 || bad}' /etc/shadow) || return 1
    printf '%s %s\n' "$uid" "$status"
}

# A single global effective context is representative only when the active
# service uses the standard configuration tree and no source-dependent Match.
plain_ssh_layout() {
    local file args environment envfiles start_stamp now primary modified
    systemctl is-active --quiet ssh.service || return 1
    args=$(systemctl show -p ExecStart --value ssh.service) || return 1
    # Require the packaged daemon command; unrecognized options may point at
    # another config. Quotes here denote literal systemd command placeholders.
    case $args in
        *"argv[]=/usr/sbin/sshd -D \$SSHD_OPTS ;"*|*'argv[]=/usr/sbin/sshd -D ;'*) ;;
        *) return 1 ;;
    esac
    if [[ -e /etc/default/ssh ]]; then
        awk '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ {next}
            /^[[:space:]]*SSHD_OPTS=/ {
                sub(/^[[:space:]]*SSHD_OPTS=[[:space:]]*/,""); sub(/[[:space:]]*#.*/,"")
                gsub(/[[:space:]]/,""); if($0!="" && $0!="\"\"" && $0!="\047\047") bad=1
                next
            }
            {bad=1}
            END {exit bad}' /etc/default/ssh || return 1
    fi
    environment=$(systemctl show -p Environment --value ssh.service) || return 1
    [[ $environment != *'SSHD_OPTS='* ]] || return 1
    envfiles=$(systemctl show -p EnvironmentFiles --value ssh.service) || return 1
    [[ -z $envfiles || $envfiles == '/etc/default/ssh (ignore_errors=yes)' ]] || return 1
    start_stamp=$(systemctl show -p ActiveEnterTimestamp --value ssh.service) || return 1
    now=$(date -d "$start_stamp" +%s) || return 1
    for file in /etc/ssh/sshd_config.d /etc/default/ssh; do
        [[ -e $file ]] || continue
        modified=$(stat -Lc %Y "$file") && [[ $modified -lt $now ]] || return 1
    done
    for file in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        if [[ ! -e $file ]]; then [[ $file == '/etc/ssh/sshd_config.d/*.conf' ]] && continue; return 1; fi
        [[ -f $file && -r $file && ! -L $file ]] || return 1
        modified=$(stat -c %Y "$file") && [[ $modified -lt $now ]] || return 1
        primary=0
        if [[ $file == /etc/ssh/sshd_config ]]; then primary=1; fi
        awk -v primary="$primary" '
            {sub(/#.*/,""); if(!NF) next}
            $0!~/^[[:space:]]*[a-zA-Z][a-zA-Z0-9]*[[:space:]]+[^[:space:]]/ {bad=1}
            {k=tolower($1)}
            k=="match" || k=="include" && (!primary || NF!=2 || $2!="/etc/ssh/sshd_config.d/*.conf") {bad=1}
            END {exit bad}' "$file" || return 1
    done
}

canonical_pam() {
    # Case-insensitive PAM directives and continued lines require a full PAM
    # parser. Leave noncanonical files to an operator rather than inferring MFA.
    awk '
        /\\[[:space:]]*$/ || /\r/ {bad=1}
        /^[[:space:]]*#/ || NF==0 {next}
        $1!~/^(@include|-?(auth|account|password|session))$/ {bad=1}
        END {exit bad}' "$1"
}
standard_pam_auth() {
    local file
    # Accept only the conventional local UNIX authentication path. A custom
    # provider, conditional substack or credential module needs operator review.
    awk '
        $1=="@include" || $1=="-auth" {bad=1}
        $1=="auth" {
            if($2=="[success=1" && $3=="default=ignore]" && $4=="pam_unix.so") {unix++; u=NR}
            else if($2=="requisite" && $3=="pam_deny.so") {deny++; d=NR}
            else if($2=="required" && $3=="pam_permit.so") {permit++; p=NR}
            else if($2!="optional" || $3!="pam_cap.so") bad=1
        }
        END {exit bad || unix!=1 || deny!=1 || permit!=1 || !(u<d && d<p)}' /etc/pam.d/common-auth || return 1
    for file in login sshd sudo su common-auth common-account common-session common-password common-session-noninteractive; do
        [[ -r /etc/pam.d/$file ]] && canonical_pam "/etc/pam.d/$file" || return 1
        # Non-auth management groups can still deny login or invoke an external
        # provider. Recognize packaged local modules, and reject unknown paths.
        awk '
            /^[[:space:]]*#/ || NF==0 || $1=="@include" {next}
            {
                matched=0
                for(i=2;i<=NF;i++) {
                    if($i~/^#/) break
                    if($i~/\.so$/) {
                        mod=$i
                        if(mod!~/^pam_(unix|deny|permit|cap|rootok|nologin|faildelay|securetty|env|group|wheel|limits|motd|lastlog|mail|keyinit|umask|systemd|loginuid|selinux|namespace|mkhomedir|warn|pwquality|pwhistory)\.so$/) bad=1
                        matched++
                    }
                }
                if(matched!=1 || /[[:space:]](include|substack)[[:space:]]/) bad=1
            }
            END {exit bad}' "/etc/pam.d/$file" || return 1
    done
    for file in login sshd sudo su; do
        [[ -r /etc/pam.d/$file ]] || return 1
        awk '
            $1=="@include" {
                if($2=="common-auth") n++
                else if($2!~/^common-(account|password|session|session-noninteractive)$/) bad=1
            }
            $1=="-auth" {bad=1}
            $1=="auth" && $3!~/^pam_(rootok|nologin|faildelay|securetty|env|group|wheel)\.so$/ {bad=1}
            END {exit bad || n!=1}' "/etc/pam.d/$file" || return 1
    done
    for file in common-account common-password common-session common-session-noninteractive; do
        [[ -r /etc/pam.d/$file ]] || return 1
        if grep -Eq '^[[:space:]]*(-?auth[[:space:]]|@include[[:space:]])' "/etc/pam.d/$file"; then return 1; fi
    done
}
aging_auth() {
    local user=$1 cfg methods home ADMIN=$1 ADMIN_CONTEXT
    if ! plain_ssh_layout || ! sshd -t; then say unknown; return 0; fi
    ADMIN_CONTEXT="user=$user,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
    cfg=$(sshd -T -C "$ADMIN_CONTEXT") || { say unknown; return 0; }
    if grep -Eiq '^(kerberosauthentication|gssapiauthentication|hostbasedauthentication) yes$' <<< "$cfg"; then say unknown; return 0; fi
    methods=$(awk '$1=="authenticationmethods" {$1=""; sub(/^ /,""); print}' <<< "$cfg") || return 1
    if [[ $methods == publickey,keyboard-interactive:pam ]] &&
        grep -Fxq 'usepam yes' <<< "$cfg" && grep -Fxq 'kbdinteractiveauthentication yes' <<< "$cfg" &&
        mfa_ready; then say mfa; return 0; fi
    if [[ $methods == publickey ]] || { [[ $methods == any ]] && grep -Fxq 'passwordauthentication no' <<< "$cfg" &&
        grep -Fxq 'kbdinteractiveauthentication no' <<< "$cfg"; }; then say key-only; return 0; fi
    home=$(getent passwd "$user" | cut -d: -f6) || { say unknown; return 0; }
    if [[ $methods != any && $methods != password ]] || ! grep -Fxq 'passwordauthentication yes' <<< "$cfg" ||
        ! grep -Fxq 'usepam yes' <<< "$cfg" || grep -Eq '^(allowusers|allowgroups|denyusers|denygroups) ' <<< "$cfg" ||
        [[ ! -d $home || ! -x $home || -e $home/.google_authenticator || -L $home/.google_authenticator ||
           -e $home/.config/Yubico/u2f_keys || -e /etc/u2f_mappings ]] ||
        ! standard_pam_auth; then say unknown; return 0; fi
    say plain
}
restore_age() {
    local user=$1 info=$2 old_uid old_max new_max data uid state current
    IFS=: read -r old_uid old_max new_max <<< "$info"
    [[ $user =~ ^[a-z_][a-z0-9_-]*$ && $user != root && $old_uid =~ ^[0-9]+$ &&
        $old_max =~ ^(-1|[0-9]+)$ && $new_max == 90 ]] || return 1
    data=$(aging_metadata "$user") || return 1
    read -r uid state _ _ current _ _ <<< "$data"
    [[ $uid == "$old_uid" && $state != system ]] || return 1
    [[ $current != "$old_max" ]] || return 0
    [[ $current == "$new_max" ]] || { fail "Password age for $user changed independently; review before recovery"; return 1; }
    chage -M "$old_max" "$user" || return 1
    data=$(aging_metadata "$user") || return 1
    read -r uid state _ _ current _ _ <<< "$data"
    [[ $uid == "$old_uid" && $current == "$old_max" ]]
}
age_accounts() {
    local user data uid state last min max inactive expires classification today age check check_uid check_last check_max
    local -a targets
    local -A seen=()
    today=$(( $(date -u +%s) / 86400 ))
    IFS=, read -ra targets <<< "$USERS"
    say 'SCOPE   Named accounts attest that upstream MFA and other uninspected sign-in paths have been ruled out.'
    for user in "${targets[@]}"; do
        [[ ! -v "seen[$user]" ]] || continue
        seen[$user]=1
        data=$(aging_metadata "$user") || { finding "$user: cannot verify an eligible local account and read its aging fields"; continue; }
        read -r uid state last min max inactive expires <<< "$data"
        case $state in
            locked|system) say "SKIP    $user: $state account"; continue ;;
            usable) ;;
            *) finding "$user: password status is $state"; continue ;;
        esac
        if (( expires >= 0 && expires <= today )); then say "SKIP    $user: account already expired"; continue; fi
        classification=$(aging_auth "$user") || return 1
        case $classification in
            mfa) say "EXEMPT  $user: required SSH MFA verified; max age stays $max"; continue ;;
            key-only) say "SKIP    $user: SSH key-only; max age stays $max"; continue ;;
            plain) ;;
            *) finding "$user: MFA unknown, custom or conditional; max age stays $max"; continue ;;
        esac
        if (( max >= 0 && max <= 90 )); then say "KEEP    $user: existing max $max days"; continue; fi
        if (( last <= 0 || min > 90 || last > today )); then finding "$user: inconsistent or unset change date/minimum; max age stays $max"; continue; fi
        age=$((today-last))
        say "PLAN    $user: password max $max -> 90 days; last changed $age days ago"
        if (( age >= 90 )); then say "NOTICE  $user: password may be immediately due for change"; fi
        if (( inactive >= 0 && age >= 90 + inactive )); then
            finding "$user: inactivity limit would immediately block access; arrange a password change first"; continue
        fi
        if [[ $MODE == apply ]]; then
            check=$(aging_metadata "$user") || { finding "$user: account changed during inspection; retry dry-run"; continue; }
            if [[ $check != "$data" ]]; then finding "$user: account or aging fields changed during inspection; retry dry-run"; continue; fi
            if [[ -z $RUN ]]; then new_run || return 1; fi
            record aging "$user" "$uid:$max:90" && chage -M 90 "$user" || return 1
            check=$(aging_metadata "$user") || return 1
            read -r check_uid _ check_last _ check_max _ _ <<< "$check"
            [[ $check_uid == "$uid" && $check_last == "$last" && $check_max == 90 ]] || return 1
            say "APPLIED $user: max age verified at 90 days"
        fi
    done
}

legacy_paths() {
    local p
    for p in /etc/sysctl.d/10_cis_hardening_sysctl.conf /etc/ssh/sshd_config.d/10_cis_hardening_sshd.conf \
        /etc/modprobe.d/cis_hardening.conf /etc/modules-load.d/cis_netfilter.conf /etc/systemd/system/lock-modules.service; do
        [[ ! -e $p && ! -L $p ]] || printf '%s\n' "$p"
    done
    for p in /etc/sysctl.conf /etc/ssh/sshd_config /etc/pam.d/sshd /etc/pam.d/common-password \
        /etc/default/grub /etc/fstab /etc/security/pwquality.conf /etc/fail2ban/jail.local; do
        [[ -r $p ]] || continue
        if grep -Eq '^# Aureum CIS Hardening - Start|^[[:space:]]*auth.*pam_google_authenticator\.so.*nullok' "$p"; then printf '%s\n' "$p"; fi
    done
}
host_audit() {
    local users shadow groups holds origins config p actual armor ntp output resolved
    if terminal_style; then printf '\n%s  HOST AUDIT%s\n  %-9s | %s\n' "$UI_CYAN" "$UI_RESET" STATUS DETAIL; fi
    if users=$(awk -F: '$3==0 {print $1}' /etc/passwd); then
        [[ $users == root ]] || finding "Review UID-zero accounts: $users"
    else finding 'Cannot inspect local accounts'; fi
    if [[ -r /etc/shadow ]]; then
        shadow=$(awk -F: '$2=="" {print $1}' /etc/shadow) || return 1
        [[ -z $shadow ]] || finding "Empty password fields for: $shadow"
        if awk -F: '$1=="root" && $2 !~ /^[!*]/ {ok=1} END {exit !ok}' /etc/shadow; then
            finding 'Root password is usable. Verify independent sudo and console recovery before deciding on locking'
        fi
    else finding 'Root privilege required to inspect shadow'; fi
    groups=$(getent group sudo) || groups=
    say "ADMINS  ${groups:-No sudo group found}"
    if have visudo; then visudo -c >/dev/null 2>&1 || finding 'sudo policy unavailable or invalid'; else finding 'visudo unavailable'; fi
    if have sshd && sshd -t 2>/dev/null && config=$(sshd -T 2>/dev/null); then
        awk '/^(port|permitrootlogin|passwordauthentication|authenticationmethods|kbdinteractiveauthentication|maxauthtries|kexalgorithms) / {print "SSH     " $0}' <<< "$config"
        grep -Fxiq 'permitrootlogin no' <<< "$config" || finding 'Review root login in effective SSH policy'
        grep -Fxiq 'passwordauthentication no' <<< "$config" || finding 'Review SSH password access and key enrollment'
        finding 'Verify Match policies and MFA using each administrator login context'
    else finding 'Cannot validate effective SSH configuration'; fi
    if have ufw && output=$(ufw status verbose 2>/dev/null); then
        say "$output"; grep -Fxq 'Status: active' <<< "$output" || finding 'UFW inactive; verify the active firewall backend'
    else finding 'Inspect nftables or the active host firewall and allowed management sources'; fi
    if have aa-status; then
        if aa-status --enabled && armor=$(aa-status --enforced 2>/dev/null) && [[ $armor =~ ^[0-9]+$ && $armor -gt 0 ]]; then
            say "APPARMOR $armor profiles in enforce mode"
        else finding 'AppArmor kernel activation or enforced profiles unverified'; fi
    else finding 'Install AppArmor tooling to verify enforced profiles'; fi
    ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null) || ntp=
    [[ $ntp == yes ]] || finding 'Clock synchronization unverified; inspect chrony or systemd-timesyncd'
    if have apt-mark && holds=$(apt-mark -o Dir::Cache::pkgcache='' -o Dir::Cache::srcpkgcache='' showhold 2>/dev/null); then
        if [[ -n $holds ]]; then finding "Review package holds: $holds"; else say 'APT     No package holds'; fi
    else finding 'Package holds unverified'; fi
    if have apt-cache; then
        start_animation 'Reading package origins'
        origins=$(apt-cache -o Dir::Cache::pkgcache='' -o Dir::Cache::srcpkgcache='' policy 2>/dev/null) || origins=
        stop_animation
        awk '/release .*o=/ {print "REPO    " $0}' <<< "$origins"
        if [[ $OS_ID == ubuntu ]]; then
            grep -F "o=Ubuntu," <<< "$origins" | grep -F "a=$OS_SUITE-security," >/dev/null ||
                finding "Ubuntu $OS_SUITE-security pocket absent from cached policy; verify source lists and cache freshness"
        else
            grep -F "o=Debian," <<< "$origins" | grep -F "n=$OS_SUITE-security," >/dev/null ||
                finding "Debian $OS_SUITE-security archive absent from cached policy; verify source lists and cache freshness"
        fi
    fi
    if [[ $OS_ID == ubuntu ]]; then
        finding 'Verify Ubuntu Pro security-status and entitlement for Universe, ESM Apps/Infra and third-party packages'
    elif have check-support-status; then
        output=$(check-support-status 2>/dev/null); resolved=$?
        if ((resolved != 0)) || [[ -n $output ]]; then finding "Review Debian package support status: $output"; fi
    else finding 'Package-level support inventory requires debian-security-support'; fi
    if [[ -e /run/reboot-required ]]; then finding 'Package-maintainer reboot marker present'
    else say 'BOOT    No package-maintainer reboot marker'; fi
    for p in /boot /home /tmp /var/tmp /dev/shm /proc /var/log/audit; do
        [[ -e $p ]] || continue
        if actual=$(findmnt -no TARGET,OPTIONS -T "$p" 2>/dev/null); then say "MOUNT   $p via $actual"; else finding "Cannot resolve mount for $p"; fi
    done
    finding 'Review mount flags, bootloader access, kernel command line, USB/removable media, IPv6 and network role with platform owner'
    finding 'Review su/PAM authorization, password aging, privileged group membership and remote account sources'
    say 'TOOLS   Legacy chkrootkit automation retired. Review site detection coverage and last successful alert delivery.'
}
# Inventory has three columns: installed binary package, installed version, base name.
# Individual v1 tasks. A choice displays its scope before any change.
PLATFORM_ROWS=(
    'ipv6|Disable IPv6 at the next boot'
    'modules|Choose kernel modules to block at next boot'
    'usb-storage|Block USB mass storage at next boot'
    'ufw|Install and enable UFW; retain existing rules'
    'apparmor|Install AppArmor and enforce selected profiles'
    'chrony|Install and enable Chrony time synchronization'
    'chkrootkit|Install and schedule a daily rootkit check'
    'root-login|Lock the root password and deny root SSH login'
    'restrict-su|Restrict su to wheel or sudo members'
    'grub|Protect grub.cfg and enable boot-time auditing'
    'enroll-otp|Enroll the invoking sudo user with Google Authenticator'
    'misc|Configure login banners, MOTD, journal and core limits'
    'lynis|Install Lynis and run a local system audit'
)

platform_description() {
    local row
    for row in "${PLATFORM_ROWS[@]}"; do
        if [[ ${row%%|*} == "$PLATFORM" ]]; then printf '%s\n' "${row#*|}"; return 0; fi
    done
    return 1
}

platform_install() {
    local pkg status
    local -a needed=()
    for pkg in "$@"; do
        status=$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null) || status=
        [[ $status == installed ]] || needed+=("$pkg")
    done
    (( ${#needed[@]} )) || return 0
    apt-get -s install --no-install-recommends -- "${needed[@]}" || return 1
    printf 'Type INSTALL to accept this package plan: '
    local reply
    read -r reply && [[ $reply == INSTALL ]] || return 1
    apt-get -o APT::Get::Assume-Yes=false install --no-install-recommends -- "${needed[@]}"
}

platform_modules() {
    local module content='' selected
    local -a rows=() modules
    if [[ $PLATFORM == usb-storage ]]; then modules=(usb_storage)
    else
        for module in cramfs dccp firewire_core firewire_ohci floppy freevxfs hfs hfsplus i2c_piix4 jffs2 joydev pcspkr psmouse rds sctp squashfs tipc udf vfat; do
            if [[ -d /sys/module/$module ]]; then rows+=("$module|Currently loaded")
            else rows+=("$module|Not currently loaded"); fi
        done
        pick_rows 'Block modules at next boot' multi '' "${rows[@]}" || return $?
        IFS=, read -ra modules <<< "$PICKED"
    fi
    for module in "${modules[@]}"; do
        content+="blacklist $module"$'\n'"install $module /bin/false"$'\n'
    done
    selected=/etc/modprobe.d/91-cis-"$PLATFORM".conf
    have update-initramfs && record rebuild initramfs - &&
        write_config "$selected" 644 "$content" && update-initramfs -u
}

platform_ufw() {
    local ports entry status
    # An inactive firewall can cut off an SSH session before new rules are verified.
    if [[ $(tty) != /dev/tty[0-9]* && $(tty) != /dev/ttyS* && $(tty) != /dev/hvc* ]]; then
        fail 'Enable the firewall from the local or VM console. For remote SSH allowances use Configure access.'; return 1
    fi
    platform_install ufw || return 1
    status=$(ufw status) || return 1
    ports=$(live_ports) || ports=''
    printf 'Detected SSH ports: %s\nAdditional allowed ports (e.g. 22/tcp 443/tcp, or blank): ' "${ports:-none verified}"
    local extras; read -r extras || return 1
    local -a rules; read -ra rules <<< "$extras"
    for entry in "${rules[@]}"; do
        [[ $entry =~ ^([1-9][0-9]{0,4})/(tcp|udp)$ && ${BASH_REMATCH[1]} -le 65535 ]] || return 1
    done
    for entry in /etc/ufw/user.rules /etc/ufw/user6.rules /etc/default/ufw /etc/ufw/ufw.conf; do snapshot file "$entry" || return 1; done
    if grep -Fxq 'Status: inactive' <<< "$status"; then record firewall previous inactive || return 1
    elif grep -Fxq 'Status: active' <<< "$status"; then record firewall previous active || return 1
    else return 1; fi
    while read -r entry; do [[ -z $entry ]] || ufw allow "$entry/tcp" || return 1; done <<< "$ports"
    for entry in "${rules[@]}"; do ufw allow "$entry" || return 1; done
    ufw default deny incoming && ufw default allow outgoing && ufw logging on && ufw --force enable && ufw status verbose
}

platform_run() {
    local content path reply admin=${SUDO_USER:-} status profile desc home mode
    local -a rows profiles
    desc=$(platform_description) || return 2
    say "PLAN    $desc"
    [[ $MODE == apply ]] || return 0
    [[ -t 0 && -t 1 ]] || { fail 'Platform changes require an interactive terminal'; return 1; }
    printf 'Type APPLY to continue: '
    if ! read -r reply || [[ $reply != APPLY ]]; then say Cancelled; return 0; fi
    new_run || return 1
    case $PLATFORM in
        ipv6)
            write_config /etc/sysctl.d/91-cis-ipv6.conf 644 $'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\nnet.ipv6.conf.lo.disable_ipv6 = 1' ;;
        modules|usb-storage) platform_modules ;;
        ufw) platform_ufw ;;
        chrony) platform_install chrony && track_timer chrony.service && chronyc tracking ;;
        apparmor)
            platform_install apparmor apparmor-utils && systemctl enable --now apparmor.service || return 1
            rows=()
            for path in /etc/apparmor.d/*; do
                [[ -f $path && ! -L $path ]] || continue
                profile=${path##*/}
                [[ $profile =~ ^[[:alnum:]_.-]+$ && $profile != *.dpkg-* && $profile != *.bak ]] || continue
                apparmor_parser -N "$path" 2>/dev/null | grep . >/dev/null && rows+=("$profile|Enforce packaged profile")
            done
            (( ${#rows[@]} )) || { finding 'No loadable AppArmor profiles found'; return 0; }
            pick_rows 'AppArmor profiles to enforce' multi '' "${rows[@]}" || return $?
            IFS=, read -ra profiles <<< "$PICKED"
            for profile in "${profiles[@]}"; do aa-enforce "/etc/apparmor.d/$profile" || return 1; done
            aa-status ;;
        chkrootkit)
            platform_install chkrootkit || return 1
            if [[ -f /etc/chkrootkit/chkrootkit.conf && -x /etc/cron.daily/chkrootkit ]]; then
                path=/etc/chkrootkit/chkrootkit.conf
                content=$(sed '/^[[:space:]]*RUN_DAILY=/d' "$path") || return 1
                write_config "$path" 640 "$content"$'\nRUN_DAILY="true"' || return 1
                finding 'Verify cron is active and chkrootkit alerts reach the administrator'
            elif systemctl cat chkrootkit.timer >/dev/null 2>&1; then track_timer chkrootkit.timer
            else fail 'No packaged chkrootkit timer or daily cron entry was found'; return 1; fi ;;
        root-login)
            [[ -n $admin && $admin != root ]] && id -Gn "$admin" | tr ' ' '\n' | grep -Fxq sudo &&
                visudo -c >/dev/null && sudo -l -U "$admin" >/dev/null && sshd -t || return 1
            path=/etc/ssh/sshd_config.d/00-cis-no-root.conf
            record reload ssh - && write_config "$path" 600 'PermitRootLogin no' && sshd -t &&
                sshd -T | grep -Fx 'permitrootlogin no' >/dev/null && systemctl reload ssh.service || return 1
            status=$(passwd -S root) || return 1
            case $status in 'root L '*) ;; 'root P '*) passwd -l root ;; *) fail 'Review local root account status'; return 1 ;; esac ;;
        restrict-su)
            [[ -n $admin && $admin != root ]] && id -Gn "$admin" | tr ' ' '\n' | grep -Fxq sudo || return 1
            pick_rows 'Group permitted to use su' single '' 'wheel|Create if absent and add the invoking administrator' 'sudo|Use existing sudo members' || return $?
            local group=sudo
            if [[ $PICKED == 1 ]]; then
                group=wheel
                getent group wheel >/dev/null || groupadd --system wheel || return 1
                usermod -aG wheel "$admin" || return 1
            fi
            path=/etc/pam.d/su
            [[ -f $path ]] && find /lib /usr/lib -name pam_wheel.so -print 2>/dev/null | grep . >/dev/null || return 1
            content=$(awk '!/^auth required pam_wheel\.so use_uid group=(sudo|wheel)$/' "$path") || return 1
            write_config "$path" 644 "auth required pam_wheel.so use_uid group=$group"$'\n'"$content" ;;
        grub)
            [[ -f /boot/grub/grub.cfg ]] && have update-grub || return 1
            snapshot file /boot/grub/grub.cfg &&
                write_config /etc/default/grub.d/91-cis-audit.cfg 644 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1"' &&
                update-grub && chown root:root /boot/grub/grub.cfg && chmod 600 /boot/grub/grub.cfg ;;
        enroll-otp)
            [[ -n $admin && $admin != root ]] || { fail 'Run with sudo from the account to enroll'; return 1; }
            home=$(getent passwd "$admin" | cut -d: -f6) || return 1
            [[ $home == /* && ! -e $home/.google_authenticator && ! -L $home/.google_authenticator ]] ||
                { fail 'Existing or unknown enrollment; inspect it before rotating credentials'; return 1; }
            platform_install libpam-google-authenticator && sudo -H -u "$admin" -- google-authenticator ;;
        misc)
            for path in /etc/issue /etc/issue.net; do write_config "$path" 644 'Authorized access only.' || return 1; done
            for path in /etc/pam.d/login /etc/pam.d/sshd; do
                [[ -f $path ]] || continue
                content=$(sed -E '/^[[:space:]]*session[[:space:]].*pam_motd\.so/s/^/# /' "$path") || return 1
                mode=$(stat -c %a "$path") || return 1
                write_config "$path" "$mode" "$content" || return 1
            done
            if [[ ! -d /etc/systemd/journald.conf.d ]]; then mkdir -m 755 /etc/systemd/journald.conf.d || return 1; fi
            record reload journald - && write_config /etc/systemd/journald.conf.d/91-cis.conf 644 $'[Journal]\nStorage=persistent' &&
                write_config /etc/security/limits.d/91-cis-core.conf 644 $'* soft core 0\n* hard core 0' &&
                systemctl restart systemd-journald && journalctl --flush ;;
        lynis) platform_install lynis && lynis audit system ;;
    esac
}

cleanup_inventory() {
    dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\t${Version}\t${Package}\n' |
        awk -F '\t' '$1=="installed" {print $2 "\t" $3 "\t" $4}'
}

cleanup_candidates() {
    local inventory simulated native
    inventory=$(cleanup_inventory) || return 1
    if [[ $ACTION == remove-legacy ]]; then
        awk -F '\t' '$3 ~ /^(telnetd|nis|yp-tools|rsh-client|rsh-redone-client|xinetd)$/ {print $1 "|" $2}' <<< "$inventory"
    else
        native=$(dpkg --print-architecture) || return 1
        simulated=$(apt-get -s autoremove) || return 1
        # Match APT's exact package identity, including architecture where present.
        awk -F '\t' -v native="$native" 'NR==FNR {
                ver[$1]=$2; if ($1 == $3 ":" native) ver[$3]=$2; next
            }
            {split($0,a," "); if (a[1]=="Remv" && a[2] in ver) print a[2] "|" ver[a[2]]}' \
            <(printf '%s\n' "$inventory") <(printf '%s\n' "$simulated")
    fi
}

cleanup_packages() {
    local candidates row selected='' plan reply again rc
    local -a rows pkgs command
    candidates=$(cleanup_candidates) || return 1
    if [[ -z $candidates ]]; then say 'No installed cleanup candidates in this category.'; return 0; fi
    mapfile -t rows <<< "$candidates"
    pkgs=()
    if [[ $CLEANUP_SELECTION == manual ]]; then
        [[ -t 0 && -t 1 ]] || { die_usage 'Manual package selection requires a terminal'; return 2; }
        pick_rows 'Packages to remove  /  installed version' multi '' "${rows[@]}" || {
            rc=$?; if (( rc == 10 )); then say 'Cancelled'; return 0; fi; return "$rc"; }
        selected=$PICKED
    fi
    for row in "${rows[@]}"; do
        row=${row%%|*}
        if [[ $CLEANUP_SELECTION == auto || ,$selected, == *,"$row",* ]]; then pkgs+=("$row"); fi
    done
    (( ${#pkgs[@]} )) || { say 'No packages selected.'; return 0; }
    command=(apt-get -o APT::Get::AutomaticRemove=false -o APT::Get::Assume-Yes=false)
    if [[ $ACTION == remove-legacy ]]; then command+=(purge); else command+=(remove); fi
    command+=(-- "${pkgs[@]}")
    plan=$("${command[0]}" -s "${command[@]:1}") || return 1
    printf '\nAPT removal preview\n%s\n' "$plan"
    [[ $MODE == apply ]] || return 0
    [[ -t 0 && -t 1 ]] || { fail 'Package removal requires a terminal'; return 1; }
    printf 'Type REMOVE to apply this APT plan: '
    if ! read -r reply || [[ $reply != REMOVE ]]; then say 'Cancelled'; return 0; fi
    again=$("${command[0]}" -s "${command[@]:1}") || return 1
    [[ $again == "$plan" ]] || { fail 'The APT plan changed. Review a fresh preview.'; return 1; }
    NEEDRESTART_SUSPEND=1 "${command[@]}"
}

packages() {
    local -a args
    local reply plan
    if [[ $ACTION == install-tools ]]; then
        args=(install --no-install-recommends dialog auditd needrestart aide aide-common
            clamav clamav-freshclam apparmor apparmor-utils unattended-upgrades
            cracklib-runtime wamerican libpam-pwquality libpwquality-tools lynis)
        if systemctl is-active --quiet crowdsec-firewall-bouncer.service 2>/dev/null; then
            finding 'Keeping the active host CrowdSec firewall bouncer. Verify its SSH decisions and enforcement'
        else args+=(fail2ban python3-systemd); fi
        if [[ $OS_ID == debian ]]; then args+=(debian-security-support); fi
    else args=(--with-new-pkgs upgrade); fi
    [[ -t 0 && -t 1 ]] || { fail 'Package transactions require an interactive terminal'; return 1; }
    printf 'Refresh APT indices and simulate the package transaction? [y/N] '
    if ! read -r reply || [[ $reply != y && $reply != Y ]]; then say 'Cancelled'; return 0; fi
    apt-get update || return 1
    plan=$(apt-get --simulate --no-remove "${args[@]}") || return 1
    say "$plan"
    printf 'Apply this package transaction? Maintainer scripts may restart services. Recover packages separately. [y/N] '
    if ! read -r reply || [[ $reply != y && $reply != Y ]]; then say 'Cancelled'; return 0; fi
    NEEDRESTART_SUSPEND=1 apt-get --no-remove "${args[@]}" || return 1
    if [[ $ACTION == install-tools ]]; then verify_password_checker || return 1; fi
    plan=$(dpkg --audit) || return 1
    if [[ -n $plan ]]; then finding "Incomplete package state: $plan"; fi
    plan=$(apt-get --simulate --no-remove --with-new-pkgs upgrade) || return 1
    if grep -Eq '^Inst |[1-9][0-9]* not upgraded' <<< "$plan"; then finding "Pending or held upgrades: $plan"; fi
    say "KERNEL  Running $(uname -r)"
    if have needrestart; then
        needrestart -b -r l || finding 'Review needrestart kernel and service status'
    else finding 'Install needrestart or compare running kernel and services with updated packages'; fi
    [[ ! -e /run/reboot-required ]] || finding 'Reboot requested by a package maintainer'
}
init_aide() {
    local p baseline=/var/lib/aide/aide.db output=/var/lib/aide/aide.db.new
    if ! have aideinit || ! trusted_dir /var/lib/aide; then finding 'Install and configure packaged AIDE tooling first'; return 0; fi
    for p in "$baseline" "$output" "$baseline.gz" "$output.gz"; do
        [[ ! -e $p && ! -L $p ]] || { fail "Existing AIDE file $p; initialization refused"; return 1; }
    done
    new_run && record baseline "$baseline" initialized || return 1
    # Pass canonical database/output explicitly. Never force replacement of an existing database.
    aideinit -d "$baseline" -o "$output" || return 1
    if [[ ! -s $baseline && -s $output && ! -L $output ]]; then
        ln -- "$output" "$baseline" && rm -- "$output" || return 1
    fi
    [[ -s $baseline && ! -L $baseline ]] || return 1
    say "Initialized $baseline. Preserve an independently protected copy."
    finding 'Verify the packaged cron or timer schedule with --apply --controls aide after approving the baseline'
}
run_controls() {
    local name before
    for name in sysctl permissions auditd fail2ban pwquality updates clamav aide; do
        if [[ $MODE == apply ]] && ! chosen "$name"; then continue; fi
        before=$FINDINGS
        if terminal_style; then
            printf '\n%s  %s%s\n  %-9s | %s\n' "$UI_CYAN" "${name^^}" "$UI_RESET" STATUS DETAIL
        else say "CHECK   $name"; fi
        if [[ $MODE != apply ]]; then start_animation "Checking $name"; fi
        "control_$name" || { fail "$name inspection or configuration failed"; return 1; }
        stop_animation
        if terminal_style && (( FINDINGS == before )); then result_row PASS "Completed $name checks with no findings"; fi
    done
}
# Each row is label|description. Single-choice lists return the highlighted index.
# Checklists return a comma-separated list of checked labels.
dialog_rows() {
    local title=$1 kind=$2 initial=$3
    shift 3
    local -a rows=("$@") items opts
    local row tag detail output code i state all=0
    while :; do
        items=(); opts=(--backtitle 'AUREUM  /  CIS HARDENING' --title "$title"
                        --clear --output-fd 3 --cancel-label Back)
        for i in "${!rows[@]}"; do
            row=${rows[i]}; tag=${row%%|*}; detail=${row#*|}
            if [[ $kind == multi ]]; then
                state=off
                if (( all )) || [[ ,$initial, == *,"$tag",* ]]; then state=on; fi
                items+=("$tag" "$detail" "$state")
            else
                items+=("$((i+1))" "$tag  |  $detail")
            fi
        done
        if [[ $kind == multi ]]; then
            opts+=(--extra-button --extra-label 'Select all' --separate-output --checklist
                   'Space toggles a row. Select all checks every row for further editing.' 0 0 0)
        else opts+=(--menu 'Use the arrow keys to move and Enter to choose.' 0 0 0); fi
        code=0
        output=$(LC_ALL="${menu_locale:-C}" dialog "${opts[@]}" "${items[@]}" 3>&1 1>&2) || code=$?
        case $code in
            0) [[ -n $output ]] || return 10
               PICKED=${output//$'\n'/,}; return 0 ;;
            3) all=1 ;;
            1|255) return 10 ;;
            *) return 2 ;;
        esac
    done
}

pick_rows() {
    if have dialog; then dialog_rows "$@"; return $?; fi
    local title=$1 kind=$2 initial=$3
    shift 3
    local -a rows=("$@") marks=()
    local idx=0 key seq digits='' i row label desc number focus pointer mark checked result cols
    local message=''
    for row in "${rows[@]}"; do
        label=${row%%|*}
        if [[ ,$initial, == *,"$label",* ]]; then marks+=(1); else marks+=(0); fi
    done
    while :; do
        printf '\e[H\e[2J%sAUREUM  /  CIS HARDENING%s   v%s\n\n%s\n' "$UI_CYAN" "$UI_RESET" "$VERSION" "$title"
        cols=${COLUMNS:-80}
        [[ $cols =~ ^[0-9]{1,3}$ ]] || cols=80
        if (( cols >= 62 )); then
            printf '     #  %-29s | %s\n' OPTION DETAILS
        else printf '     #  OPTION\n'; fi
        printf '%s\n' '  ---------------------------------------'
        for i in "${!rows[@]}"; do
            row=${rows[i]}; label=${row%%|*}; desc=${row#*|}
            focus=''; pointer=' '; mark=''
            if (( i == idx )); then focus=$UI_FOCUS; pointer=$UI_FOCUS_MARK; fi
            if [[ $kind == multi ]]; then
                if (( marks[i] )); then mark="[x] "; else mark="[ ] "; fi
            fi
            number=$((i+1))
            [[ $kind != home || $label != Exit ]] || number=0
            printf '%s %s %2d  ' "$focus" "$pointer" "$number"
            if (( cols >= 62 )); then printf '%-29s | %s' "$mark$label" "$desc"
            else printf '%s%s' "$mark" "$label"; fi
            printf '%s\n' "$UI_RESET"
        done
        printf '\n%sUp/Down%s move   ' "$UI_CYAN" "$UI_RESET"
        if [[ $kind == multi ]]; then printf 'Space toggle   a select all   Enter accept'
        else printf 'Space/Enter select'; fi
        printf '   q back\n%s%s%s%s' "$UI_AMBER" "$message" "$UI_RESET" "$digits"
        IFS= read -rsn1 key || return 2
        case $key in
            $'\e')
                IFS= read -rsn1 -t 0.3 seq || continue
                [[ $seq == '[' || $seq == O ]] || continue
                IFS= read -rsn1 -t 0.3 seq || continue
                case $seq in
                    A) idx=$(((idx+${#rows[@]}-1)%${#rows[@]})) ;;
                    B) idx=$(((idx+1)%${#rows[@]})) ;;
                esac
                digits=''; message='' ;;
            [0-9]) if (( ${#digits} < 2 )); then digits+=$key; fi ;;
            a|A) if [[ $kind == multi ]]; then for i in "${!marks[@]}"; do marks[i]=1; done; fi ;;
            q|Q) return 10 ;;
            ' '|'')
                if [[ -n $digits ]]; then
                    number=$((10#$digits)); digits=''
                    if [[ $kind == home && $number == 0 ]]; then number=${#rows[@]}; fi
                    if (( number < 1 || number > ${#rows[@]} )); then message='Choose a listed row. '; continue; fi
                    idx=$((number-1))
                fi
                if [[ $kind == multi ]]; then
                    if [[ $key == ' ' ]]; then marks[idx]=$((1-marks[idx])); message=''; continue; fi
                    result=''
                    for checked in "${!rows[@]}"; do
                        (( marks[checked] )) || continue
                        result+=${result:+,}${rows[checked]%%|*}
                    done
                    if [[ -z $result ]]; then message='Select at least one control. '; continue; fi
                    PICKED=$result
                else PICKED=$((idx+1)); fi
                printf '\n'; return 0 ;;
        esac
    done
}

MENU_ROWS=(
    'Audit this host|Inspect current settings'
    'Preview hardening plan|Read-only inspection'
    'Apply host controls|Change selected settings'
    'Configure access|SSH, MFA or firewall'
    'Password aging|Named local accounts'
    'Install security tools|Preview packages first'
    'Upgrade packages|Preview upgrades first'
    'Initialize AIDE|Create integrity baseline'
    'Restore a run|Recover tracked settings'
    'Confirm SSH access|Use a second session'
    'Help|Commands and exit codes'
    'Remove legacy packages|Installed legacy software'
    'Remove unused dependencies|APT autoremove candidates'
    'Additional v1 controls|Network, devices, boot, services and accounts'
    'Exit|Close menu'
)

render_menu() {
    local i n row
    printf '\nAUREUM CIS HARDENING\n  #  %-29s | %s\n' OPERATION DETAILS
    for i in "${!MENU_ROWS[@]}"; do
        n=$(((i+1)%${#MENU_ROWS[@]})); row=${MENU_ROWS[i]}
        printf '%3d  %-29s | %s\n' "$n" "${row%%|*}" "${row#*|}"
    done
}
# Interactive menu builds the same validated arguments as the non-interactive CLI.
interactive_menu() {
    local choice role controls access admin source users mode run_id confirm
    MENU_ARGS=()
    while :; do
        if [[ -t 0 ]] && terminal_style; then
            pick_rows 'OPERATIONS' home '' "${MENU_ROWS[@]}" || return $?
            choice=$((PICKED % ${#MENU_ROWS[@]}))
        else
            render_menu
            read -r -p 'Choice: ' choice || return 2
        fi
        if [[ $choice =~ ^([1-9]|1[0-4])$ ]]; then
            local row=${MENU_ROWS[choice-1]}
            printf '\n  %-29s | %s\n\n' "${row%%|*}" "${row#*|}"
        fi
        case $choice in
            1) MENU_ARGS=(--audit); return 0 ;;
            2|3)
                if [[ -t 0 ]] && terminal_style; then
                    pick_rows 'HOST ROLE' single '' 'server|Endpoint or application host' 'router|Forwards network traffic' || { [[ $? == 10 ]] && continue; return 2; }
                    if [[ $PICKED == 1 ]]; then role=server; else role=router; fi
                    pick_rows 'HOST CONTROLS' multi sysctl,permissions \
                        'sysctl|Kernel and network settings' 'permissions|File ownership and modes' \
                        'auditd|System audit rules' 'fail2ban|SSH jail' 'pwquality|Password quality' \
                        'updates|Security update schedule' 'clamav|Malware scanning' 'aide|File integrity checks' || { [[ $? == 10 ]] && continue; return 2; }
                    controls=$PICKED
                else
                    read -r -p 'Host role [server/router] (server): ' role || return 2
                    printf '%s\n' 'Available controls: sysctl, permissions, auditd, fail2ban, pwquality, updates, clamav, aide.'
                    read -r -p 'Comma-separated controls (sysctl,permissions): ' controls || return 2
                    role=${role:-server}
                    controls=${controls:-sysctl,permissions}
                fi
                if [[ $choice == 2 ]]; then
                    MENU_ARGS=(--dry-run --role "$role" --controls "$controls")
                else
                    printf 'Apply controls %s to the %s host. Review backups and console access first.\n' "$controls" "$role"
                    read -r -p 'Type APPLY to proceed: ' confirm || return 2
                    [[ $confirm == APPLY ]] || continue
                    MENU_ARGS=(--apply --role "$role" --controls "$controls")
                fi
                return 0 ;;
            4)
                if [[ -t 0 ]] && terminal_style; then
                    pick_rows 'ACCESS POLICY' single '' 'ssh|Key-only access' 'mfa|Enrolled SSH users' 'firewall|Allow management source' || { [[ $? == 10 ]] && continue; return 2; }
                    local options=(ssh mfa firewall)
                    access=${options[PICKED-1]}
                else read -r -p 'Access change [ssh/mfa/firewall]: ' access || return 2; fi
                read -r -p 'Non-root sudo administrator: ' admin || return 2
                MENU_ARGS=(--apply --access "$access" --admin "$admin")
                if [[ $access == firewall ]]; then
                    read -r -p 'Management source CIDR: ' source || return 2
                    MENU_ARGS+=(--source "$source")
                fi
                printf '%s\n' 'Access changes require a live SSH administrator session and a second session to confirm.'
                read -r -p 'Type APPLY to proceed: ' confirm || return 2
                [[ $confirm == APPLY ]] || continue
                return 0 ;;
            5)
                if [[ -t 0 ]] && terminal_style; then
                    pick_rows 'PASSWORD AGING' single '' 'dry-run|Preview account changes' 'apply|Change maximum age' || { [[ $? == 10 ]] && continue; return 2; }
                    local options=(dry-run apply)
                    mode=${options[PICKED-1]}
                else read -r -p 'Mode [dry-run/apply] (dry-run): ' mode || return 2; fi
                read -r -p 'Local human accounts, comma separated: ' users || return 2
                mode=${mode:-dry-run}
                case $mode in dry-run|apply) ;; *) say 'Choose dry-run or apply.'; continue ;; esac
                MENU_ARGS=("--$mode" --password-expiry-days 90 --users "$users")
                if [[ $mode == apply ]]; then
                    printf '%s\n' 'A password older than 90 days may become due immediately. Review MFA paths first.'
                    read -r -p 'Type APPLY to proceed: ' confirm || return 2
                    [[ $confirm == APPLY ]] || continue
                fi
                return 0 ;;
            6|7|8)
                case $choice in
                    6) MENU_ARGS=(--apply --install-tools) ;;
                    7) MENU_ARGS=(--apply --upgrade) ;;
                    8) MENU_ARGS=(--apply --init-aide) ;;
                esac
                printf 'Selected %s. Package operations have no package rollback; AIDE baselines are retained.\n' "${MENU_ARGS[1]}"
                read -r -p 'Type APPLY to proceed: ' confirm || return 2
                [[ $confirm == APPLY ]] || continue
                return 0 ;;
            9|10)
                read -r -p 'Recorded run ID: ' run_id || return 2
                if [[ $choice == 9 ]]; then
                    MENU_ARGS=(--restore "$run_id")
                    read -r -p 'Type RESTORE to proceed: ' confirm || return 2
                    [[ $confirm == RESTORE ]] || continue
                else
                    MENU_ARGS=(--confirm-access "$run_id")
                fi
                return 0 ;;
            14)
                pick_rows 'Additional hardening controls' single '' "${PLATFORM_ROWS[@]}" || { [[ $? == 10 ]] && continue; return 2; }
                local task=${PLATFORM_ROWS[PICKED-1]%%|*}
                MENU_ARGS=(--apply --platform "$task"); return 0 ;;
            11) usage ;;
            12|13)
                local category=remove-legacy
                [[ $choice != 13 ]] || category=remove-unused
                pick_rows 'Package selection' single '' 'Auto|Select all category candidates' 'Manual|Choose individual packages or select all' || { [[ $? == 10 ]] && continue; return 2; }
                if [[ $PICKED == 1 ]]; then mode=auto; else mode=manual; fi
                MENU_ARGS=(--apply "--$category" "$mode"); return 0 ;;
            0) return 10 ;;
            *) printf '%s\n' 'Choose a listed number.' ;;
        esac
    done
}

main() {
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    local menu_locale=${menu_locale:-${LC_ALL:-${LC_CTYPE:-${LANG:-C}}}}
    palette
    export PATH LC_ALL=C
    unset CDPATH
    set -o pipefail
    local result=0 legacy pending
    parse "$@" || result=$?
    if ((result == 10)); then return 0; fi
    ((result == 0)) || return "$result"
    if [[ -t 0 && -t 1 ]] && { (( $# == 0 )) || [[ $# == 1 && $1 == --no-animation ]]; }; then
        INTERACTIVE=1
    fi
    if ((INTERACTIVE)); then
        [[ -t 0 && -t 1 ]] || { die_usage 'Interactive mode requires a terminal'; return 2; }
        while :; do
            result=0
            interactive_menu || result=$?
            if ((result == 10)); then return 0; fi
            ((result == 0)) || return "$result"
            ((ANIMATION)) || MENU_ARGS+=(--no-animation)
            # Each operation gets fresh counters, traps and transaction state.
            ( INTERACTIVE=0; main "${MENU_ARGS[@]}" ) || result=$?
            case $result in
                0) result_row DONE 'Operation complete.' ;;
                3) result_row REVIEW 'See findings above.' ;;
                130|143) return "$result" ;;
                *) result_row ERROR "Operation stopped (exit $result). See detail above." ;;
            esac
            read -r -p 'Press Enter to return to the menu: ' || return 0
        done
    fi
    preflight || return $?
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    say "Aureum CIS Hardening $VERSION | mode=$MODE | role=$ROLE"
    legacy=$(legacy_paths) || return 1
    if [[ -n $legacy ]]; then
        finding "Legacy v1 configuration. Compare against original backups before migrating:
$legacy"
        if [[ $MODE == apply ]]; then fail 'Reconcile v1 drop-ins/managed blocks, then repeat dry-run'; return 1; fi
    fi
    if [[ $MODE == audit || $MODE == dry-run ]] && [[ $ACTION != restore && $ACTION != confirm-access ]]; then
        if [[ $MODE == dry-run ]]; then say "PLAN    role=$ROLE controls=$CONTROLS operation=${ACTION:-baseline} access=${ACCESS:-none}; no changes"; fi
        if [[ $ACTION == remove-legacy || $ACTION == remove-unused ]]; then cleanup_packages || return $?
        elif [[ $ACTION == platform ]]; then platform_run || return $?
        elif [[ $ACTION == aging ]]; then age_accounts || return 1
        else run_controls && host_audit || return 1; fi
    else
        umask 077
        secure_state || { fail 'Cannot open protected transaction state'; return 1; }
        case $ACTION in
            restore) restore_run || { fail "Restore incomplete: $RUN_ID"; return 1; }; return 0 ;;
            confirm-access) confirm_access || { fail "Could not confirm access for $RUN_ID; check pending recovery state"; return 1; }; return 0 ;;
        esac
        for pending in "$STATE"/*/pending "$STATE"/*/in-progress; do
            [[ ! -e $pending ]] || { fail "Finish or restore pending transaction at $pending"; return 1; }
        done
        case $ACTION in
            access) access_transaction || {
                if [[ -n $RUN && -e $RUN/pending ]]; then restore_run || fail "Automatic restore incomplete: $RUN_ID"; fi
                fail 'Access transaction failed'; return 1; } ;;
            aging) if ! age_accounts; then
                    if [[ -n $RUN ]]; then restore_run || fail "Automatic restore incomplete: $RUN_ID"; fi
                    fail 'Password aging operation failed'; return 1
                fi
                [[ -z $RUN ]] || rm -f -- "$RUN/in-progress" || return 1 ;;
            platform)
                local task_rc=0
                platform_run || task_rc=$?
                if (( task_rc != 0 )); then
                    if [[ -n $RUN ]]; then restore_run || { fail "Restore incomplete: $RUN_ID"; return 1; }; fi
                    if (( task_rc == 10 )); then say Cancelled; return 0; fi
                    fail "Platform task stopped: $PLATFORM"; return 1
                fi
                [[ -z $RUN ]] || rm -f -- "$RUN/in-progress" || return 1 ;;
            remove-legacy|remove-unused) cleanup_packages || return $? ;;
            install-tools|upgrade) packages || { fail 'Package operation failed'; return 1; } ;;
            init-aide) init_aide || { fail 'AIDE initialization failed'; return 1; }
                [[ -z $RUN ]] || rm -f -- "$RUN/in-progress" || return 1 ;;
            '') new_run || return 1
                if ! run_controls; then
                    restore_run || fail "Automatic restore incomplete: $RUN_ID"
                    return 1
                fi
                rm -f -- "$RUN/in-progress" || return 1 ;;
        esac
    fi
    if terminal_style; then
        printf '\n%s  RUN SUMMARY%s\n  %-12s | %-8s | %s\n  %-12s | %-8s | %s\n' "$UI_CYAN" "$UI_RESET" MODE REVIEWS ERRORS "$MODE" "$FINDINGS" "$FAILURES"
    else say "RESULT  failures=$FAILURES review=$FINDINGS"; fi
    (( FAILURES == 0 )) || return 1
    (( FINDINGS == 0 )) || return 3
    return 0
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; exit $?; fi

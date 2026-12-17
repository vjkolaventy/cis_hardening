#!/usr/bin/env bash
#################################################################################
#
#   Aureum CIS Hardening v2  ·  Mission Control
#   -------------------------------------------
#   Interactive CIS benchmark audit, dry-run and hardening for
#   Debian 12 / 13 and Ubuntu 22.04 / 24.04 / 26.04 LTS.
#
#   Copyright (c) 2025-2026 Aureum Network Private Limited
#   Contributors: Vijay Kolaventy, Abhishek Bandla
#   GitHub      : https://github.com/vjkolaventy/cis_hardening
#
#   Aureum CIS Hardening comes with ABSOLUTELY NO WARRANTY.
#   This is free software, and you are welcome to redistribute it under
#   the terms of the GNU General Public License v3. See LICENSE.
#
#   Control IDs follow the section layout of the CIS Debian / Ubuntu
#   benchmarks. This tool implements a curated subset of the benchmark
#   and is not a substitute for a CIS-CAT assessment.
#
#################################################################################

set -o pipefail
shopt -s extglob nullglob

APP_VERSION="2.0.0"
SCRIPT_NAME=${0##*/}
STATE_DIR=/var/lib/cis-hardening
BACKUP_ROOT=/var/backups/cis-hardening
LOG_DIR=/var/log/cis-hardening

# Files this tool owns (drop-ins wherever the OS supports them)
F_MODPROBE=/etc/modprobe.d/cis-hardening.conf
F_SYSCTL=/etc/sysctl.d/99-zz-cis-hardening.conf
F_SSHD=/etc/ssh/sshd_config.d/00-cis-hardening.conf
F_SUDOERS=/etc/sudoers.d/60-cis-hardening
F_GRUB=/etc/default/grub.d/60-cis-hardening.cfg
F_PWQ=/etc/security/pwquality.conf.d/50-cis-hardening.conf
F_JOURNALD=/etc/systemd/journald.conf.d/60-cis-hardening.conf
F_AUDIT_RULES_DIR=/etc/audit/rules.d
F_LIMITS=/etc/security/limits.d/60-cis-hardening.conf
F_PROFILE_UMASK=/etc/profile.d/60-cis-umask.sh
F_PROFILE_TMOUT=/etc/profile.d/60-cis-tmout.sh
F_PROFILE_2FA=/etc/profile.d/99-cis-2fa-setup.sh # sorts last: quitting it skips nothing else

# ---- runtime options (CLI / settings) ----
MODE=""            # tui | audit | dry-run | apply | restore | list | list-runs
DRY_RUN=0
ASSUME_YES=0
LYNIS_MODE=ask
NO_COLOR=0
FORCE=0
PROFILE_LVL=1      # 1 | 2
PROFILE_TYPE=S     # S (server) | W (workstation)
CONTROLS_ARG=""    # comma list of IDs or sections, "failing" or "all"
RESTORE_ID=""
REPORT_FILE=""
ADMIN_EMAIL=root
EXTRA_PORTS=""     # e.g. "80/tcp,443/tcp,51820/udp"
SSH_GROUP=sshusers
UFW_OUTGOING=allow # allow | deny
ADMIN_USER=${SUDO_USER:-}
[[ $ADMIN_USER == root ]] && ADMIN_USER=""

SETTINGS_TOUCHED=0 # 1 once a setting was given on the command line
PKG_REMOVAL=keep   # keep (configuration and data stay, reinstall restores the service) | purge
# Log retention: automatic values are sized to the disk; manual uses the values below.
LOG_MODE=auto          # auto | manual
LOG_JOURNAL_MB=""      # journal size limit
LOG_DAYS=""            # journal retention
LOG_FREQ=""            # daily | weekly | monthly
LOG_KEEP=""            # rotated copies to keep
AUDIT_LOG_POLICY=keep  # keep (CIS: never delete) | rotate (cap the size)
AUDIT_LOG_MB=""        # audit log budget when rotating
# Remote logging
REMOTE_LOG=off         # off | on
REMOTE_LOG_HOST="" REMOTE_LOG_PORT=514 REMOTE_LOG_PROTO=tcp
RESTORE_ALL=0 UNDO_ARG="" PKG_ARG=""
SET_ARGS=()
RUN_ID=""
RUN_DIR=""
RUN_LOG=/dev/null
PLAN_FILE=/dev/null

# ---------------------------------------------------------------- colours ----
setup_colors() {
    if ((NO_COLOR)) || [[ ! -t 1 && $MODE != tui ]]; then
        R="" BLD="" DIM="" ITL="" UND="" RED="" GRN="" YEL="" BLU="" MAG="" CYN="" GRY="" ORG="" PNK="" WHT=""
        return
    fi
    R=$'\e[0m' BLD=$'\e[1m' DIM=$'\e[2m' ITL=$'\e[3m' UND=$'\e[4m'
    RED=$'\e[38;5;203m' GRN=$'\e[38;5;84m' YEL=$'\e[38;5;221m' BLU=$'\e[38;5;75m'
    MAG=$'\e[38;5;213m' CYN=$'\e[38;5;87m' GRY=$'\e[38;5;245m' ORG=$'\e[38;5;215m'
    PNK=$'\e[38;5;211m' WHT=$'\e[38;5;255m'
}

have() { command -v "$1" >/dev/null 2>&1; }
have_systemd() { [[ -d /run/systemd/system ]]; }
say() { printf '%s\n' "$*"; }
warn() { printf '%s⚠  %s%s\n' "$YEL" "$*" "$R" >&2; }
die() { printf '%s✘  %s%s\n' "$RED" "$1" "$R" >&2; exit "${2:-1}"; } # message [exit code]
ts() { printf '%(%F %T)T' -1; }
logline() { [[ $RUN_LOG != /dev/null ]] && printf '[%s] %s\n' "$(ts)" "$*" >>"$RUN_LOG"; return 0; }

# ------------------------------------------------------------- OS detect ----
OS_ID="" OS_VER="" OS_NAME="" OS_CODENAME="" BENCHMARK="" OS_SUPPORTED=0 VIRT=""
detect_os() {
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID=${ID:-unknown} OS_VER=${VERSION_ID:-?} OS_CODENAME=${VERSION_CODENAME:-}
    fi
    case "$OS_ID:$OS_VER" in
        debian:12)    OS_NAME="Debian 12";        BENCHMARK="CIS Debian Linux 12 Benchmark v2.0.0";          OS_SUPPORTED=1 ;;
        debian:13)    OS_NAME="Debian 13";        BENCHMARK="CIS Debian Linux 13 Benchmark v1.1.0";          OS_SUPPORTED=1 ;;
        ubuntu:22.04) OS_NAME="Ubuntu 22.04 LTS"; BENCHMARK="CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0";   OS_SUPPORTED=1 ;;
        ubuntu:24.04) OS_NAME="Ubuntu 24.04 LTS"; BENCHMARK="CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0";   OS_SUPPORTED=1 ;;
        ubuntu:26.04) OS_NAME="Ubuntu 26.04 LTS"; BENCHMARK="CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0";   OS_SUPPORTED=1 ;;
        *)            OS_NAME="${PRETTY_NAME:-$OS_ID $OS_VER}"; BENCHMARK="no matching CIS benchmark"; OS_SUPPORTED=0 ;;
    esac
    VIRT=$(systemd-detect-virt 2>/dev/null || true)
    [[ $VIRT == none ]] && VIRT="bare metal"
    systemd-detect-virt -cq 2>/dev/null && VIRT="container ($(systemd-detect-virt -c 2>/dev/null))"
}
is_ubuntu() { [[ $OS_ID == ubuntu ]]; }
in_container() { [[ $VIRT == container* ]]; }

# ------------------------------------------------------------------ CLI ----
usage() {
    cat <<EOF
${BLD}Aureum CIS Hardening v$APP_VERSION${R} · CIS audit and hardening for Debian & Ubuntu

${BLD}USAGE${R}
  sudo ./$SCRIPT_NAME                      open Mission Control (interactive TUI)
  sudo ./$SCRIPT_NAME --audit              read-only audit, prints a report
  sudo ./$SCRIPT_NAME --dry-run            show exactly what apply would change
  sudo ./$SCRIPT_NAME --apply --yes        apply the default selection non-interactively
  sudo ./$SCRIPT_NAME --restore RUN_ID     restore files changed by a previous run

${BLD}OPTIONS${R}
  -p, --profile P       l1-server (default) | l2-server | l1-workstation | l2-workstation
                          Level 1  essential hardening, little or no impact on services
                          Level 2  Level 1 + defence in depth (full auditing, stricter
                                   lockdown); can restrict functionality
                          workstation profiles keep desktop needs (GUI, Wi-Fi, USB) at Level 1
  -c, --controls LIST   comma list of control IDs or section numbers, e.g. 5.1,3.3.1,X
                        special values: failing (default), all
      --email ADDR      address for security notifications (default: root)
      --ports LIST      extra ports to open in UFW, e.g. 80/tcp,443/tcp
      --ssh-group NAME  group allowed to SSH in (default: sshusers)
      --admin USER      your non-root admin account (default: the user who ran sudo);
                        it is kept in the SSH group and guards against lock-out
      --outgoing P      UFW outgoing policy: allow (default) | deny
      --log-tuning V    log retention for control 6.4.8: auto (default, sized to the disk) or
                        manual values, e.g. journal=500,days=60,rotate=weekly,keep=8
                        (journal size in MB; rotate is daily, weekly or monthly)
      --audit-logs V    keep (default, CIS: never delete) | rotate | rotate:MB (cap the size)
      --remote-log V    send logs to a log server for control 6.4.9: HOST[:PORT][/tcp|udp|tls],
                        e.g. logs.example.com:6514/tls — or off (default)
      --report FILE     also write the audit/dry-run report to FILE (plain text)
      (settings are saved to /etc/cis-hardening.conf on apply and reused on later runs)
      --list            list all controls and exit
      --list-runs       history of runs on this machine (profile, score, snapshots)
      --list-changes    settings this script changed and packages it added or removed
      --undo IDS        undo individual settings, e.g. --undo 5.1.13,5.4.3.2 — or --undo all
                        (add --dry-run to preview)
      --set ID:KEY=V    use your own value for a setting, e.g. --set 5.1.13:logingracetime=30
                        (SSH, password and timeout settings; see --list-changes and the README)
      --package-removal keep (default: configuration and data stay, reinstall restores the service)
                        | purge (remove permanently)
      --reinstall-package NAMES   put back packages this script removed (see --list-changes)
      --remove-package NAMES      remove packages this script installed, e.g. auditd,aide,ufw
                        (the settings that depend on them are undone first)
      --restore-snapshot FILE   put back the files this script changed from a snapshot of /etc
                        in /root/cis-hardening-backups (add --all-etc for the whole of /etc)
      --no-color        disable colours in text output
      --force           allow apply on an unsupported OS or inside a container
  -y, --yes             do not ask for confirmation (apply mode)
      --lynis           run both Lynis audits on Apply; install the tool if needed
      --no-lynis        skip both Lynis audits
  -h, --help            show this help

${BLD}EXIT CODES${R}  0 = all selected checks pass · 3 = findings remain · 1 = error
EOF
}

parse_args() {
    while (($#)); do
        case $1 in
            --audit) MODE=audit ;;
            --dry-run) DRY_RUN=1; [[ -z $MODE || $MODE == apply ]] && MODE=dry-run ;;
            --apply) [[ $MODE == dry-run ]] || MODE=apply ;;
            --restore) MODE=restore; RESTORE_ID=${2:-}; shift ;;
            --restore-snapshot) MODE=restore-snapshot; RESTORE_ID=${2:-}; shift ;;
            --all-etc) RESTORE_ALL=1 ;;
            --undo) MODE=undo; UNDO_ARG=${2:-}; shift ;;
            --list-changes) MODE=list-changes ;;
            --reinstall-package) MODE=pkg-reinstall; PKG_ARG=${2:-}; shift ;;
            --remove-package) MODE=pkg-remove; PKG_ARG=${2:-}; shift ;;
            --set) SET_ARGS+=("${2:-}"); shift ;;
            --package-removal) PKG_REMOVAL=${2:-}; [[ $PKG_REMOVAL == @(keep|purge) ]] || die "--package-removal must be keep or purge" 2; shift ;;
            --list) MODE=list ;;
            --list-runs) MODE=list-runs ;;
            -p | --profile)
                case ${2:-} in
                    l1-server | l1s | 1) PROFILE_LVL=1 PROFILE_TYPE=S ;;
                    l2-server | l2s | 2) PROFILE_LVL=2 PROFILE_TYPE=S ;;
                    l1-workstation | l1w) PROFILE_LVL=1 PROFILE_TYPE=W ;;
                    l2-workstation | l2w) PROFILE_LVL=2 PROFILE_TYPE=W ;;
                    *) die "unknown profile '${2:-}'" 2 ;;
                esac
                shift ;;
            -c | --controls) CONTROLS_ARG=${2:-}; shift ;;
            --email) ADMIN_EMAIL=${2:-root}; SETTINGS_TOUCHED=1; shift ;;
            --ports) EXTRA_PORTS=${2:-}; SETTINGS_TOUCHED=1; shift ;;
            --ssh-group) SSH_GROUP=${2:-sshusers}; SETTINGS_TOUCHED=1; shift ;;
            --admin) ADMIN_USER=${2:-}; SETTINGS_TOUCHED=1; shift ;;
            --log-tuning) parse_log_tuning "${2:-}"; SETTINGS_TOUCHED=1; shift ;;
            --audit-logs) parse_audit_logs "${2:-}"; SETTINGS_TOUCHED=1; shift ;;
            --remote-log) parse_remote_log "${2:-}"; SETTINGS_TOUCHED=1; shift ;;
            --outgoing) UFW_OUTGOING=${2:-allow}; SETTINGS_TOUCHED=1; shift ;;
            --report) REPORT_FILE=${2:-}; shift ;;
            --no-color) NO_COLOR=1 ;;
            --force) FORCE=1 ;;
            --lynis) LYNIS_MODE=run ;;
            --no-lynis) LYNIS_MODE=skip ;;
            -y | --yes) ASSUME_YES=1 ;;
            -h | --help) MODE=help ;;
            *) die "unknown option '$1' (see --help)" 2 ;;
        esac
        shift
    done
    if [[ -z $MODE ]]; then
        if [[ -t 0 && -t 1 ]]; then MODE=tui; else MODE=audit; fi
    fi
    [[ $UFW_OUTGOING == @(allow|deny) ]] || die "--outgoing must be allow or deny" 2
    if [[ -n $ADMIN_USER ]]; then
        local auid
        auid=$(id -u "$ADMIN_USER" 2>/dev/null) || die "--admin: no such user '$ADMIN_USER'" 2
        ((auid != 0)) || die "--admin must be a personal, non-root account" 2
    fi
    valid_ports "$EXTRA_PORTS" || die "invalid --ports value '$EXTRA_PORTS'" 2
    [[ $ADMIN_EMAIL == root || $ADMIN_EMAIL =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "invalid e-mail '$ADMIN_EMAIL'" 2
}

# Settings are saved when you apply, and loaded on the next run, so an audit compares the
# system with what you chose. Command-line options override saved values for that run.
F_SETTINGS=/etc/cis-hardening.conf
SETTINGS_SAVED=0
settings_text() {
    cat <<EOF
# Aureum CIS Hardening v2 — settings used by the last apply.
# Change them in Mission Control (Settings) or with command-line options; they are saved on apply.
ADMIN_EMAIL=$ADMIN_EMAIL
EXTRA_PORTS=$EXTRA_PORTS
SSH_GROUP=$SSH_GROUP
UFW_OUTGOING=$UFW_OUTGOING
LOG_MODE=$LOG_MODE
LOG_JOURNAL_MB=$LOG_JOURNAL_MB
LOG_DAYS=$LOG_DAYS
LOG_FREQ=$LOG_FREQ
LOG_KEEP=$LOG_KEEP
AUDIT_LOG_POLICY=$AUDIT_LOG_POLICY
AUDIT_LOG_MB=$AUDIT_LOG_MB
REMOTE_LOG=$REMOTE_LOG
REMOTE_LOG_HOST=$REMOTE_LOG_HOST
REMOTE_LOG_PORT=$REMOTE_LOG_PORT
REMOTE_LOG_PROTO=$REMOTE_LOG_PROTO
PROFILE=L$PROFILE_LVL$PROFILE_TYPE
PKG_REMOVAL=$PKG_REMOVAL
EOF
    local k # your own values for individual settings (Change)
    for k in "${!OVR[@]}"; do printf 'SET.%s=%s\n' "$k" "${OVR[$k]}"; done | sort
}
load_saved_settings() { # the file is read as data, never executed; anything invalid is ignored
    [[ -r $F_SETTINGS ]] || return 0
    local k v num='^[0-9]{1,6}$'
    while IFS='=' read -r k v; do
        case $k in
            ADMIN_EMAIL) [[ $v == root || $v =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] && ADMIN_EMAIL=$v ;;
            EXTRA_PORTS) valid_ports "$v" && EXTRA_PORTS=$v ;;
            SSH_GROUP) [[ $v =~ ^[a-z_][a-z0-9_-]*$ ]] && SSH_GROUP=$v ;;
            UFW_OUTGOING) [[ $v == @(allow|deny) ]] && UFW_OUTGOING=$v ;;
            LOG_MODE) [[ $v == @(auto|manual) ]] && LOG_MODE=$v ;;
            LOG_JOURNAL_MB) [[ -z $v || $v =~ $num ]] && LOG_JOURNAL_MB=$v ;;
            LOG_DAYS) [[ -z $v || $v =~ $num ]] && LOG_DAYS=$v ;;
            LOG_FREQ) [[ -z $v || $v == @(daily|weekly|monthly) ]] && LOG_FREQ=$v ;;
            LOG_KEEP) [[ -z $v || $v =~ $num ]] && LOG_KEEP=$v ;;
            AUDIT_LOG_POLICY) [[ $v == @(keep|rotate) ]] && AUDIT_LOG_POLICY=$v ;;
            AUDIT_LOG_MB) [[ -z $v || $v =~ $num ]] && AUDIT_LOG_MB=$v ;;
            REMOTE_LOG) [[ $v == @(on|off) ]] && REMOTE_LOG=$v ;;
            REMOTE_LOG_HOST) [[ -z $v ]] || valid_host "$v" && REMOTE_LOG_HOST=$v ;;
            REMOTE_LOG_PORT) [[ $v =~ ^[0-9]{1,5}$ ]] && ((v >= 1 && v <= 65535)) && REMOTE_LOG_PORT=$v ;;
            REMOTE_LOG_PROTO) [[ $v == @(tcp|udp|tls) ]] && REMOTE_LOG_PROTO=$v ;;
            PROFILE) [[ $v =~ ^L([12])([SW])$ ]] && PROFILE_LVL=${BASH_REMATCH[1]} PROFILE_TYPE=${BASH_REMATCH[2]} ;;
            PKG_REMOVAL) [[ $v == @(keep|purge) ]] && PKG_REMOVAL=$v ;;
            SET.*) [[ ${k#SET.} =~ ^[0-9A-Za-z.]+:[a-z_]+$ && $v =~ ^[A-Za-z0-9:,._-]{1,40}$ ]] && OVR[${k#SET.}]=$v ;; # checked again once the settings table is loaded
        esac
    done <"$F_SETTINGS"
    [[ $REMOTE_LOG == on && -z $REMOTE_LOG_HOST ]] && REMOTE_LOG=off
    SETTINGS_SAVED=1
    return 0
}
valid_host() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || $1 =~ ^\[?[0-9A-Fa-f:]+:[0-9A-Fa-f:]*\]?$ ]]; }

parse_log_tuning() { # auto | journal=MB,days=N,rotate=FREQ,keep=N
    local kv k v
    [[ $1 == auto ]] && { LOG_MODE=auto; return 0; }
    [[ -n $1 ]] || die "--log-tuning needs a value (see --help)" 2
    LOG_MODE=manual
    IFS=',' read -ra _lt <<<"$1"
    for kv in "${_lt[@]}"; do
        k=${kv%%=*} v=${kv#*=}
        case $k in
            journal) [[ $v =~ ^[0-9]+$ ]] && ((v >= 16 && v <= 102400)) || die "--log-tuning: journal must be 16-102400 (MB)" 2; LOG_JOURNAL_MB=$v ;;
            days) [[ $v =~ ^[0-9]+$ ]] && ((v >= 1 && v <= 3650)) || die "--log-tuning: days must be 1-3650" 2; LOG_DAYS=$v ;;
            rotate) [[ $v == @(daily|weekly|monthly) ]] || die "--log-tuning: rotate must be daily, weekly or monthly" 2; LOG_FREQ=$v ;;
            keep) [[ $v =~ ^[0-9]+$ ]] && ((v >= 1 && v <= 366)) || die "--log-tuning: keep must be 1-366" 2; LOG_KEEP=$v ;;
            *) die "--log-tuning: unknown key '$k' (use journal, days, rotate, keep)" 2 ;;
        esac
    done
}
parse_audit_logs() { # keep | rotate | rotate:MB
    case $1 in
        keep) AUDIT_LOG_POLICY=keep ;;
        rotate) AUDIT_LOG_POLICY=rotate ;;
        rotate:*)
            local v=${1#rotate:}
            [[ $v =~ ^[0-9]+$ ]] && ((v >= 16 && v <= 102400)) || die "--audit-logs: size must be 16-102400 (MB)" 2
            AUDIT_LOG_POLICY=rotate AUDIT_LOG_MB=$v LOG_MODE=manual ;;
        *) die "--audit-logs must be keep, rotate or rotate:MB" 2 ;;
    esac
}
parse_remote_log() { # off | HOST[:PORT][/PROTO]
    [[ $1 == off ]] && { REMOTE_LOG=off; return 0; }
    [[ $1 =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:([0-9]{1,5}))?(/(tcp|udp|tls))?$ ]] ||
        die "--remote-log must be HOST[:PORT][/tcp|udp|tls] or off" 2
    REMOTE_LOG=on REMOTE_LOG_HOST=${BASH_REMATCH[1]} REMOTE_LOG_PROTO=${BASH_REMATCH[5]:-tcp}
    REMOTE_LOG_PORT=${BASH_REMATCH[3]:-}
    [[ -n $REMOTE_LOG_PORT ]] || { if [[ $REMOTE_LOG_PROTO == tls ]]; then REMOTE_LOG_PORT=6514; else REMOTE_LOG_PORT=514; fi; }
    ((REMOTE_LOG_PORT >= 1 && REMOTE_LOG_PORT <= 65535)) || die "--remote-log: port must be 1-65535" 2
}

valid_ports() { # "80/tcp,443,1000:2000/udp"
    local p
    [[ -z $1 ]] && return 0
    IFS=',' read -ra _ports <<<"$1"
    for p in "${_ports[@]}"; do
        [[ $p =~ ^([0-9]{1,5})(:([0-9]{1,5}))?(/(tcp|udp))?$ ]] || return 1
        ((BASH_REMATCH[1] >= 1 && BASH_REMATCH[1] <= 65535)) || return 1
        [[ -z ${BASH_REMATCH[3]} ]] || ((BASH_REMATCH[3] >= BASH_REMATCH[1] && BASH_REMATCH[3] <= 65535)) || return 1
        [[ -n ${BASH_REMATCH[3]} && -z ${BASH_REMATCH[5]} ]] && return 1 # ufw needs a protocol for ranges
    done
    return 0
}

# =================================================================================
#  Change layer. Every write goes through these helpers so that dry-run can show
#  an exact plan (with diffs) and apply can back up each file once per run.
# =================================================================================

note() { printf '%s\n' "$*" >>"$PLAN_FILE"; }

new_run() {
    RUN_ID=$(date +%Y%m%d-%H%M%S)
    if ((DRY_RUN)); then
        RUN_DIR=$(mktemp -d /tmp/cis-hardening-dryrun.XXXXXX) || die "cannot create temp dir"
    else
        RUN_DIR=$BACKUP_ROOT/run-$RUN_ID
        mkdir -p "$RUN_DIR/files" "$LOG_DIR" || die "cannot create $RUN_DIR"
        chmod 0700 "$BACKUP_ROOT" "$RUN_DIR"
        : >"$RUN_DIR/manifest"
    fi
    mkdir -p "$RUN_DIR/plan" "$RUN_DIR/flags"
    RUN_LOG=$RUN_DIR/run.log
    : >"$RUN_LOG"
    logline "run $RUN_ID started · mode=$MODE dry_run=$DRY_RUN · $OS_NAME · profile L$PROFILE_LVL$PROFILE_TYPE"
}

# ---- change journal ----------------------------------------------------------------
# While a control is applied, everything it changes is written to its journal, so that
# one setting can be undone later without touching the others. One record per line,
# fields separated by the unit-separator character:
#   D path existed mode owner diff-file     a file was written or removed (line diff kept)
#   M path old-mode old-owner               permissions or ownership changed
#   C class inverse description             a command ran; class: 1 = inverse undoes it,
#                                           2 = inverse runs after files are put back,
#                                           n = nothing to undo, 0 = cannot be undone automatically
#   P install|remove mode pkg=version...    packages (never undone with a setting)
#   X flag                                  service to reload / config to regenerate afterwards
US=$'\x1f'
JOURNAL=""    # journal file of the control being applied (set by apply_one)
JOURNAL_OFF=0 # 1 while undoing: an undo is not itself recorded as a change
UNDO_NEXT=""  # how the next do_cmd can be undone
jrec() {
    [[ -n $JOURNAL && $JOURNAL_OFF == 0 && $DRY_RUN == 0 ]] || return 0
    printf '%s\n' "$1" >>"$JOURNAL"
}
undo_with() { UNDO_NEXT="1$US$*"; } # the shell command that reverses the next do_cmd
undo_last() { UNDO_NEXT="2$US$*"; } # same, but it must run after the files are back
undo_none() { UNDO_NEXT="n$US"; }   # the next do_cmd leaves nothing to undo

flag() { : >"$RUN_DIR/flags/$1"; jrec "X$US$1"; }
flagged() { [[ -e $RUN_DIR/flags/$1 ]]; }

# do_cmd "what it does" cmd args...   (runs, or records the plan in dry-run)
do_cmd() {
    local desc=$1 u=${UNDO_NEXT:-0$US}
    UNDO_NEXT=""
    shift
    if ((DRY_RUN)); then
        note "  ▸ would run: $*"
        return 0
    fi
    note "  ▸ $desc"
    logline "\$ $*"
    "$@" </dev/null >>"$RUN_LOG" 2>&1
    local rc=$?
    if ((rc)); then note "    ✘ failed (exit $rc): $*"; logline "exit $rc"; else jrec "C$US$u$US$desc"; fi
    return $rc
}
JDF=""
jdiff_prep() { # before-file after-file (either may be /dev/null) — compare the real files, byte for byte
    JDF=""
    [[ -n $JOURNAL && $JOURNAL_OFF == 0 ]] || return 0
    JDF=$RUN_DIR/.jdiff.tmp
    diff -U0 "$1" "$2" >"$JDF" 2>/dev/null
    return 0
}
jdiff() { # path existed mode owner → D record pointing at the line diff prepared by jdiff_prep
    [[ -n $JDF ]] || return 0
    local n=1
    [[ -f $JOURNAL ]] && n=$(($(wc -l <"$JOURNAL") + 1))
    mv -f "$JDF" "$JOURNAL.$n.diff"
    JDF=""
    jrec "D$US$1$US$2$US$3$US$4$US${JOURNAL##*/}.$n.diff"
}

# Back up a path once per run so --restore can put it back (or delete it).
backup_path() {
    local f=$1
    ((DRY_RUN)) && return 0
    [[ -n $RUN_DIR && -f $RUN_DIR/manifest ]] || return 0
    grep -qxF "$f" <(cut -f2 "$RUN_DIR/manifest") 2>/dev/null && return 0
    if [[ -e $f || -L $f ]]; then
        mkdir -p "$RUN_DIR/files${f%/*}"
        cp -a "$f" "$RUN_DIR/files$f" 2>>"$RUN_LOG"
        printf '1\t%s\n' "$f" >>"$RUN_DIR/manifest"
    else
        printf '0\t%s\n' "$f" >>"$RUN_DIR/manifest"
    fi
}

# write_file PATH CONTENT [MODE] [OWNER]  — atomic, diffed in dry-run
write_file() {
    local f=$1 content=${2%$'\n'} mode=${3:-${FILE_MODE[$1]:-}} own=${4:-root:root} cur="" exists=0 src
    src=$(planned_src "$f")
    if [[ -f $src ]]; then exists=1; cur=$(<"$src"); fi
    if ((exists)) && [[ $cur == "$content" ]]; then
        if [[ -n $mode && $(stat -c %a "$f") != "${mode#0}" ]]; then
            backup_meta "$f"
            undo_none
            do_cmd "chmod $mode $f" chmod "$mode" "$f"
        fi
        return 0
    fi
    if ((DRY_RUN)); then
        if ((exists)); then note "  ✎ would modify $f"; else note "  ✎ would create $f"; fi
        diff -u --label "$f (now)" --label "$f (planned)" \
            <( ((exists)) && printf '%s\n' "$cur") <(printf '%s\n' "$content") |
            tail -n +3 | sed 's/^/      /' >>"$PLAN_FILE"
        mkdir -p "$RUN_DIR/shadow${f%/*}" && printf '%s\n' "$content" >"$RUN_DIR/shadow$f"
        return 0
    fi
    local omode=$mode oown=$own
    ((exists)) && { omode=$(stat -c %a "$f"); oown=$(stat -c %U:%G "$f"); }
    [[ -z $mode ]] && { if ((exists)); then mode=$omode; else mode=0644; fi; }
    backup_path "$f"
    mkdir -p "${f%/*}" || return 1
    local tmp
    tmp=$(mktemp "${f%/*}/.cis-tmp.XXXXXX") || return 1
    if printf '%s\n' "$content" >"$tmp" && chmod "$mode" "$tmp" && chown "$own" "$tmp"; then
        if ((exists)); then jdiff_prep "$f" "$tmp"; else jdiff_prep /dev/null "$tmp"; fi
        if mv -f "$tmp" "$f"; then
            if ((exists)); then note "  ✎ modified $f"; else note "  ✎ created $f"; fi
            logline "wrote $f"
            jdiff "$f" "$exists" "${omode:-$mode}" "$oown"
            return 0
        fi
    fi
    rm -f "$tmp"
    note "    ✘ could not write $f"
    return 1
}

# remove_file PATH — backed up first, so --restore brings it back
remove_file() {
    local f=$1
    [[ -e $f ]] || return 0
    if ((DRY_RUN)); then note "  ✎ would remove $f"; return 0; fi
    backup_path "$f"
    local wmode wown
    wmode=$(stat -c %a "$f") wown=$(stat -c %U:%G "$f")
    JDF=""
    [[ -f $f ]] && jdiff_prep "$f" /dev/null
    if rm -f "$f"; then
        note "  ✎ removed $f"
        logline "removed $f"
        jdiff "$f" 1 "$wmode" "$wown"
        return 0
    fi
    note "    ✘ could not remove $f"
    return 1
}

# In dry-run, later steps must see the content planned by earlier steps.
planned_src() {
    if ((DRY_RUN)) && [[ -n $RUN_DIR && -f $RUN_DIR/shadow$1 ]]; then echo "$RUN_DIR/shadow$1"; else echo "$1"; fi
}

# kv_edit FILE KEY_REGEX "NEW LINE" [HEADER]
# Ensures exactly one active line matching ^\s*KEY_REGEX(\s|=|$); comments out duplicates.
kv_edit() {
    kv_compute "$@" && write_file "$1" "$KV_NEW"
}
kv_compute() { # same args as kv_edit → KV_NEW
    local f=$1 src cur=""
    src=$(planned_src "$f")
    [[ -f $src ]] && cur=$(<"$src")
    kv_text "$cur" "$2" "$3" "${4:-}"
}
# kv_edit_many FILE HEADER "Key=value"... — several keys, one write (the key is the text before = or space)
kv_edit_many() {
    local f=$1 header=$2 src cur="" line key
    shift 2
    src=$(planned_src "$f")
    [[ -f $src ]] && cur=$(<"$src")
    for line in "$@"; do
        key=${line%%[= ]*}
        kv_text "$cur" "$key" "$line" "$header"
        cur=$KV_NEW
    done
    write_file "$f" "$cur"
}
kv_text() { # current-text KEY_REGEX "NEW LINE" [HEADER] → KV_NEW
    local cur=$1 kre=$2 line=$3 header=${4:-}
    if [[ -z $cur ]]; then
        KV_NEW=${header:+$header$'\n'}$line
    else
        KV_NEW=$(awk -v k="$kre" -v l="$line" '
            BEGIN { done = 0; re = "^[[:space:]]*" tolower(k) "([[:space:]]|=|$)" }
            { if (tolower($0) ~ re) {
                  if (!done) { print l; done = 1 } else { print "# " $0 "    # disabled by cis-hardening" }
                  next }
              print }
            END { if (!done) print l }' <<<"$cur")
    fi
}

# kv_remove FILE KEY_REGEX — comment out active lines
kv_remove() {
    local f=$1 kre=$2 cur new src
    src=$(planned_src "$f")
    [[ -f $src ]] || return 0
    cur=$(<"$src")
    new=$(awk -v k="$kre" 'BEGIN{ re = "^[[:space:]]*" tolower(k) "([[:space:]]|=|$)" }
        { if (tolower($0) ~ re) print "# " $0 "    # disabled by cis-hardening"; else print }' <<<"$cur")
    write_file "$f" "$new"
}

set_mode() { # path mode
    local f=$1 m=$2
    [[ -e $f ]] || return 0
    [[ $(stat -Lc %a "$f") == "${m#0}" ]] && return 0
    backup_meta "$f"
    undo_none # the M record puts the mode back
    do_cmd "chmod $m $f" chmod "$m" "$f"
}
set_owner() { # path user:group
    local f=$1 o=$2
    [[ -e $f ]] || return 0
    [[ $(stat -Lc %U:%G "$f") == "$o" ]] && return 0
    backup_meta "$f"
    undo_none
    do_cmd "chown $o $f" chown "$o" "$f"
}
# Permissions-only changes are recorded so restore can reset mode/owner.
backup_meta() {
    ((DRY_RUN)) && return 0
    [[ -n $RUN_DIR && -f $RUN_DIR/manifest ]] || return 0
    local om oo
    om=$(stat -Lc %a "$1") oo=$(stat -Lc %U:%G "$1")
    printf 'M\t%s\t%s\t%s\n' "$1" "$om" "$oo" >>"$RUN_DIR/manifest"
    jrec "M$US$1$US$om$US$oo"
}

apt_install() {
    local p missing=()
    for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
    ((${#missing[@]})) || return 0
    if ((DRY_RUN)); then note "  ▸ would install: ${missing[*]}"; return 0; fi
    if [[ ! -e $RUN_DIR/flags/apt-updated ]]; then
        undo_none
        do_cmd "refresh package lists" apt-get update -q && : >"$RUN_DIR/flags/apt-updated"
    fi
    undo_none
    do_cmd "install ${missing[*]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${missing[@]}" || return 1
    local got=()
    for p in "${missing[@]}"; do
        PKG[$p]=1
        got+=("$p=$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null)")
    done
    jrec "P${US}install$US-$US${got[*]}"
}

# Package removal. PKG_REMOVAL=keep leaves configuration and data on disk, so a later
# reinstall brings the service back as it was; purge deletes them for good.
installed_versions() { dpkg-query -W -f='${Package}=${Version} ${db:Status-Abbrev}\n' 2>/dev/null | awk '$2 ~ /^ii/ {print $1}' | sort; }
apt_remove() {
    local p present=() verb=remove before gone
    for p in "$@"; do pkg_installed "$p" && present+=("$p"); done
    ((${#present[@]})) || return 0
    [[ $PKG_REMOVAL == purge ]] && verb=purge
    if ((DRY_RUN)); then
        if [[ $verb == purge ]]; then note "  ▸ would remove permanently (configuration and data deleted): ${present[*]}"
        else note "  ▸ would remove, keeping configuration and data: ${present[*]}"; fi
        return 0
    fi
    before=$(installed_versions)
    undo_none
    do_cmd "$verb ${present[*]}" env DEBIAN_FRONTEND=noninteractive apt-get "$verb" -y -q "${present[@]}" || return 1
    for p in "${present[@]}"; do unset "PKG[$p]"; done
    gone=$(comm -23 <(printf '%s\n' "$before") <(installed_versions) | paste -sd' ')
    jrec "P${US}remove$US$PKG_REMOVAL$US$gone"
    [[ $gone == *" "* ]] && note "  ℹ apt removed: $gone"
    return 0
}
apt_purge() { apt_remove "$@"; }

svc_enable_now() {
    local u inv
    for u in "$@"; do
        inv=""
        if ((!DRY_RUN)); then
            systemctl is-active --quiet "$u" 2>/dev/null || inv="systemctl stop $u"
            systemctl is-enabled --quiet "$u" 2>/dev/null || inv="systemctl disable $u${inv:+; $inv}"
        fi
        if [[ -n $inv ]]; then undo_with "$inv"; else undo_none; fi
        do_cmd "enable --now $u" systemctl enable --now "$u" || return 1
    done
}

# --------------------------------------------------------------- restore ----
list_runs() {
    local d n
    printf '%s%-22s %-8s %s%s\n' "$BLD" "RUN ID" "FILES" "STARTED" "$R"
    for d in "$BACKUP_ROOT"/run-*/; do
        [[ -f $d/manifest ]] || continue
        n=$(grep -c . "$d/manifest")
        printf '%-22s %-8s %s\n' "${d%/}" "$n" "$(head -1 "$d/run.log" 2>/dev/null | cut -c2-20)"
    done | sed "s#$BACKUP_ROOT/run-##"
}

restore_run() {
    local id=${1#run-} d f kind mode own restored=0
    d=$BACKUP_ROOT/run-$id
    [[ -n $id && -f $d/manifest ]] || die "no run '$id' under $BACKUP_ROOT (see --list-runs)"
    say "${BLD}Restoring run $id${R}"
    # Walk the manifest backwards so the oldest state wins.
    while IFS=$'\t' read -r kind f mode own; do
        case $kind in
            1) cp -a "$d/files$f" "$f" && say "  ${GRN}✔${R} restored $f" ;;
            0) rm -f "$f" && say "  ${GRN}✔${R} removed  $f (did not exist before)" ;;
            M) [[ -e $f ]] && chmod "$mode" "$f" && chown "$own" "$f" && say "  ${GRN}✔${R} reset    $f → $mode $own" ;;
        esac
        ((restored++))
    done < <(tac "$d/manifest")
    say ""
    say "Reloading affected services…"
    sysctl --system >/dev/null 2>&1
    if sshd -t 2>/dev/null; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; fi
    have augenrules && augenrules --load >/dev/null 2>&1
    grep -q 'rsyslog' "$d/manifest" && systemctl try-restart rsyslog 2>/dev/null
    systemctl restart systemd-journald 2>/dev/null
    have update-grub && [[ -n $(grep -F /etc/default/grub "$d/manifest") ]] && update-grub >/dev/null 2>&1
    say "${GRN}${BLD}Restored $restored item(s).${R} Packages installed or removed by that run are not reverted."
    say "A reboot is recommended if kernel modules, GRUB or PAM settings were restored."
}

# =================================================================================
#  Facts & caches
# =================================================================================
declare -A PKG=() SSHD=() SYSCTL_CFG=() FILE_MODE=()
SSH_PORTS=()
SSHD_STATE="absent" # ok | absent | error
MODCONF=""
FS_SCAN_FILE="" FS_SCAN_PID="" FS_SCANNED=0
FS_WWF=() FS_WWD=() FS_UNOWNED=() FS_SUID=()
ANIM_CB="" # optional function called while waiting on background work (TUI animation)
MANAGED_HDR="# Managed by Aureum CIS Hardening v2 — https://github.com/vjkolaventy/cis_hardening"

FILE_MODE[$F_SSHD]=0600
FILE_MODE[$F_SUDOERS]=0440
FILE_MODE[$F_MODPROBE]=0644

pkg_installed() { [[ -n ${PKG[$1]:-} ]]; }

# cat that prints nothing when a glob matched no files. A bare "cat" with no
# arguments would read the terminal and hang (nullglob is on).
cat_files() { (($#)) || return 0; cat -- "$@" 2>/dev/null; }

FACT_STEP_CB="" # optional function told which facts are being collected (TUI splash)
fact_step() { [[ -n $FACT_STEP_CB ]] && "$FACT_STEP_CB" "$1"; return 0; }

load_pkgs() {
    PKG=()
    local n s
    while read -r n s; do
        [[ $s == "install ok installed" ]] && PKG[$n]=1
    done < <(dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null)
}

load_sshd() {
    SSHD=() SSH_PORTS=() SSHD_STATE=absent
    have sshd || [[ -x /usr/sbin/sshd ]] || return 0
    local out k v
    if ! out=$(timeout 15 /usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null); then
        SSHD_STATE=error
        return 0
    fi
    SSHD_STATE=ok
    while read -r k v; do
        [[ $k == port ]] && SSH_PORTS+=("$v")
        [[ -n ${SSHD[$k]+x} ]] || SSHD[$k]=$v
    done <<<"$out"
}

declare -A SYSCTL_SRC=()
load_sysctl_cfg() {
    # systemd-sysctl order: unique basenames sorted, /etc wins over /run over /usr/lib
    SYSCTL_CFG=() SYSCTL_SRC=()
    local -A pick=()
    local d f b k v line
    for d in /usr/lib/sysctl.d /lib/sysctl.d /usr/local/lib/sysctl.d /run/sysctl.d /etc/sysctl.d; do
        for f in "$d"/*.conf; do pick[${f##*/}]=$f; done
    done
    local files=()
    while read -r b; do [[ -n $b ]] && files+=("${pick[$b]}"); done < <(printf '%s\n' "${!pick[@]}" | sort)
    # /etc/sysctl.conf is read last by procps when not linked as 99-sysctl.conf
    [[ -f /etc/sysctl.conf && -z ${pick[99-sysctl.conf]:-} ]] && files+=(/etc/sysctl.conf)
    # UFW applies its own sysctl file every time the firewall starts, after everything else
    f=$(ufw_sysctl_file)
    [[ -n $f ]] && files+=("$f")
    for f in "${files[@]}"; do
        [[ -f $f && -r $f ]] || continue # e.g. a dangling 99-sysctl.conf link
        while IFS= read -r line; do
            line=${line%%#*}
            [[ $line == *=* ]] || continue
            k=${line%%=*} v=${line#*=}
            k=${k//[[:space:]]/} k=${k#-} k=${k//\//.}
            v=${v#"${v%%[![:space:]]*}"} v=${v%"${v##*[![:space:]]}"}
            [[ -n $k ]] && SYSCTL_CFG[$k]=$v SYSCTL_SRC[$k]=$f
        done <"$f"
    done
}

load_caches() {
    fact_step "disk space"
    load_disk_facts
    fact_step "installed packages"
    load_pkgs
    fact_step "SSH daemon settings"
    load_sshd
    fact_step "kernel parameters"
    load_sysctl_cfg
    fact_step "kernel module rules"
    MODCONF=$(timeout 15 modprobe --showconfig 2>/dev/null | grep -E '^(install|blacklist) ')
}

# Background scan of local filesystems (world-writable, unowned, SUID/SGID).
fs_scan_start() {
    [[ -n $FS_SCAN_PID ]] && return 0
    [[ -n $FS_SCAN_FILE ]] && rm -f "$FS_SCAN_FILE"
    FS_SCAN_FILE=$(mktemp /tmp/cis-fsscan.XXXXXX)
    local mounts=()
    mapfile -t mounts < <(findmnt -rn -o TARGET,FSTYPE 2>/dev/null |
        awk '$2 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs)$/ {print $1}')
    ((${#mounts[@]})) || mounts=(/)
    (
        timeout 180 find "${mounts[@]}" -xdev \
            \( -path /proc -o -path /sys -o -path /run -o -path /snap -o -path '/var/lib/docker/*' -o -path '/var/lib/containers/*' \) -prune -o \
            \( -type f -perm -0002 -printf 'WWF\t%p\n' \) -o \
            \( -type d -perm -0002 ! -perm -1000 -printf 'WWD\t%p\n' \) -o \
            \( \( -nouser -o -nogroup \) -printf 'UNO\t%p\n' \) -o \
            \( -type f \( -perm -4000 -o -perm -2000 \) -printf 'SUID\t%p\n' \) 2>/dev/null
    ) >"$FS_SCAN_FILE" &
    FS_SCAN_PID=$!
}

fs_scan_wait() {
    ((FS_SCANNED)) && return 0
    [[ -z $FS_SCAN_PID ]] && fs_scan_start
    while kill -0 "$FS_SCAN_PID" 2>/dev/null; do
        if [[ -n $ANIM_CB ]]; then "$ANIM_CB"; else sleep 0.2; fi
    done
    wait "$FS_SCAN_PID" 2>/dev/null
    FS_WWF=() FS_WWD=() FS_UNOWNED=() FS_SUID=()
    local t p
    while IFS=$'\t' read -r t p; do
        case $t in
            WWF) FS_WWF+=("$p") ;; WWD) FS_WWD+=("$p") ;;
            UNO) FS_UNOWNED+=("$p") ;; SUID) FS_SUID+=("$p") ;;
        esac
    done <"$FS_SCAN_FILE"
    FS_SCANNED=1
}

# Run a slow command in the background while the TUI keeps animating.
bg_wait() {
    "$@" &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [[ -n $ANIM_CB ]]; then "$ANIM_CB"; else sleep 0.1; fi
    done
    wait "$pid"
}

# =================================================================================
#  Generic control kinds.  audit_<kind> ARGS → returns
#     0 PASS · 1 FAIL · 2 MANUAL/REVIEW · 3 N/A · 4 PENDING (configured, reboot needed)
#  and sets DETAIL.  apply_<kind> ARGS makes the change through the change layer.
# =================================================================================
DETAIL=""
INUSE=0 # set by audits that detect a feature in active use (deselects by default)

# ---- kernel modules ------------------------------------------------------------
mod_disabled() { # name → 0 disabled/absent, 1 enabled, 2 built-in
    local m=$1 mu=${1//-/_} info
    if ! info=$(modinfo -F filename "$mu" 2>/dev/null) && ! info=$(modinfo -F filename "$m" 2>/dev/null); then
        return 0
    fi
    [[ $info == *builtin* ]] && return 2
    grep -q "^$mu " /proc/modules 2>/dev/null && return 1
    grep -Eq "^install ($mu|$m) /(usr/)?bin/(false|true)" <<<"$MODCONF" || return 1
    grep -Eq "^blacklist ($mu|$m)$" <<<"$MODCONF" || return 1
    return 0
}
audit_mod() {
    local m bad=() builtin=() rc
    for m in $1; do
        mod_disabled "$m"
        rc=$?
        ((rc == 1)) && bad+=("$m")
        ((rc == 2)) && builtin+=("$m")
        grep -q "^${m//-/_} " /proc/modules 2>/dev/null && INUSE=1
    done
    if ((${#bad[@]})); then
        DETAIL="available: ${bad[*]}"
        grep -q "^${bad[0]//-/_} " /proc/modules 2>/dev/null && DETAIL+=" (currently loaded)"
        return 1
    fi
    if ((${#builtin[@]})); then DETAIL="built into kernel: ${builtin[*]} — cannot be disabled"; return 2; fi
    DETAIL="not loadable"
    return 0
}
apply_mod() {
    local m
    for m in $1; do
        kv_edit "$F_MODPROBE" "install[[:space:]]+$m" "install $m /bin/false" "$MANAGED_HDR" || return 1
        kv_edit "$F_MODPROBE" "blacklist[[:space:]]+$m" "blacklist $m" "$MANAGED_HDR" || return 1
        if grep -q "^${m//-/_} " /proc/modules 2>/dev/null; then
            undo_none # a reboot (or modprobe) loads it again once the blacklist is gone
            do_cmd "unload $m" modprobe -r "$m" || note "    ⚠ $m is in use; it stays loaded until reboot"
        fi
    done
    flag initramfs
}
fix_mod() { echo "Adds 'install <mod> /bin/false' and 'blacklist <mod>' to $F_MODPROBE, unloads the module and rebuilds the initramfs."; }

# ---- sysctl --------------------------------------------------------------------
sysctl_runtime() { # key → SYSCTL_RT (empty if key missing)
    local p=/proc/sys/${1//.//}
    SYSCTL_RT=""
    [[ -r $p ]] || return 1
    read -r SYSCTL_RT <"$p"
    SYSCTL_RT=${SYSCTL_RT//[[:space:]]/ }
}
# A value written as N+ means "N or stricter" (ptrace_scope 1, 2 and 3 all satisfy CIS): a system that is
# already stricter passes and is never lowered.
sysctl_ok() { # have want atleast(0|1)
    if (($3)); then [[ $1 =~ ^[0-9]+$ ]] && (($1 >= $2)); else [[ $1 == "$2" ]]; fi
}
# Settings where an interface that already exists keeps its own value, so 'all' and 'default' are not
# enough: for IPv4 the kernel uses "all OR interface", for IPv6 only the interface value counts.
sysctl_per_if() { # key → 0 and PI_FAM PI_NAME for net.ipvN.conf.all.<one of those>
    PI_FAM="" PI_NAME=""
    case $1 in
        net.ipv4.conf.all.send_redirects | net.ipv4.conf.all.accept_redirects | net.ipv4.conf.all.secure_redirects) PI_FAM=ipv4 ;;
        net.ipv6.conf.all.accept_ra | net.ipv6.conf.all.accept_redirects) PI_FAM=ipv6 ;;
        *) return 1 ;;
    esac
    PI_NAME=${1##*.}
}
ufw_sysctl_file() { # the sysctl file UFW loads each time the firewall starts (IPT_SYSCTL), if there is one
    local f
    f=$(sed -n 's/^[[:space:]]*IPT_SYSCTL=//p' /etc/default/ufw 2>/dev/null | tail -n 1)
    f=${f//\"/}
    f=${f//\'/}
    [[ -n $f && -f $f ]] && echo "$f"
    return 0
}
# Files that are read after ours and would set a key back: files sorted later in /etc/sysctl.d,
# /etc/sysctl.conf (procps reads it last) and UFW's own sysctl file.
sysctl_other_files() { # → SOF[]
    local f b ours=${F_SYSCTL##*/} LC_ALL=C
    SOF=()
    for f in /etc/sysctl.d/*.conf; do
        b=${f##*/}
        [[ $b > $ours && -f $f && ! -L $f ]] && SOF+=("$f")
    done
    [[ -f /etc/sysctl.conf ]] && SOF+=(/etc/sysctl.conf)
    f=$(ufw_sysctl_file)
    [[ -n $f ]] && SOF+=("$f")
    return 0
}
sysctl_conflicts() { # key value atleast — comment out lines in those files that set the key to something else
    local k=$1 v=$2 al=${3:-0} f src cur new kre=${1//./[./]}
    sysctl_other_files
    for f in "${SOF[@]}"; do
        src=$(planned_src "$f")
        [[ -r $src ]] || continue
        cur=$(<"$src")
        new=$(awk -v k="$kre" -v v="$v" -v al="$al" -v by="${F_SYSCTL##*/}" '
            BEGIN { re = "^[[:space:]]*-?" k "[[:space:]]*=" }
            { if ($0 ~ re) {
                  val = $0; sub(/^[^=]*=[[:space:]]*/, "", val); sub(/[[:space:]]*(#.*)?$/, "", val)
                  if ((al && val + 0 < v + 0) || (!al && val != v)) { print "# " $0 "    # disabled by cis-hardening: set in " by; next } }
              print }' <<<"$cur")
        [[ $new == "$cur" ]] && continue
        write_file "$f" "$new" || return 1
        note "    ↳ $f set $k to something else — that line is now commented out"
    done
    return 0
}
ufw_sysctl_sync() { # UFW was just installed or is about to start: do not let its sysctl file undo ours
    local src line k v
    src=$(planned_src "$F_SYSCTL")
    [[ -r $src && -n $(ufw_sysctl_file) ]] || return 0
    while IFS= read -r line; do
        line=${line%%#*}
        [[ $line == *=* && $line != *'*'* ]] || continue
        k=${line%%=*} v=${line#*=}
        k=${k//[[:space:]]/} v=${v//[[:space:]]/}
        [[ -n $k && -n $v ]] || continue
        sysctl_conflicts "$k" "$v" || return 1
    done <"$src"
    return 0
}
sysctl_set_ifaces() { # family name value — set it on the interfaces that already exist
    local p ifn cur inv="" todo=() names=()
    for p in /proc/sys/net/"$1"/conf/*/"$2"; do
        ifn=${p%/*}
        ifn=${ifn##*/}
        [[ $ifn == all || $ifn == default ]] && continue
        [[ $ifn =~ ^[A-Za-z0-9._:@-]+$ ]] || continue
        read -r cur <"$p" 2>/dev/null || continue
        [[ $cur == "$3" ]] && continue
        todo+=("$p")
        names+=("$ifn")
        inv+="echo '$cur' >'$p' 2>/dev/null; "
    done
    ((${#todo[@]})) || return 0
    if ((DRY_RUN)); then note "  ▸ would also set $2=$3 on the existing interface(s): ${names[*]}"; return 0; fi
    undo_with "${inv}true"
    # shellcheck disable=SC2016
    do_cmd "set $2=$3 on existing interface(s): ${names[*]}" bash -c 'v=$1; shift; rc=0; for p; do echo "$v" >"$p" || rc=1; done; exit $rc' _ "$3" "${todo[@]}"
}
audit_sysctl() {
    local kv k v al cfg src bad=() note_txt="" p ifn cur gk off
    for kv in $1; do
        k=${kv%%=*} v=${kv#*=} al=0
        [[ $v == *+ ]] && v=${v%+} al=1
        if ! sysctl_runtime "$k"; then
            [[ $k == net.ipv6.* ]] && { note_txt=" (IPv6 disabled)"; continue; }
            bad+=("$k unsupported")
            continue
        fi
        cfg=${SYSCTL_CFG[$k]:-} src=${SYSCTL_SRC[$k]:-}
        if ! sysctl_ok "$SYSCTL_RT" "$v" "$al"; then
            if [[ -n $src && $src != "$F_SYSCTL" && $cfg == "$SYSCTL_RT" ]]; then bad+=("$k=$SYSCTL_RT (set by $src)")
            else bad+=("$k=$SYSCTL_RT"); fi
        elif ! sysctl_ok "$cfg" "$v" "$al"; then
            if [[ -n $cfg && -n $src && $src != "$F_SYSCTL" ]]; then bad+=("$k is set back to $cfg by $src")
            else bad+=("$k not persisted"); fi
        fi
        if sysctl_per_if "$k"; then # the interfaces that exist now must have it too
            off=()
            for p in /proc/sys/net/"$PI_FAM"/conf/*/"$PI_NAME"; do
                ifn=${p%/*}
                ifn=${ifn##*/}
                [[ $ifn == all || $ifn == default || $ifn == lo ]] && continue
                read -r cur <"$p" 2>/dev/null || continue
                [[ $cur == "$v" ]] || off+=("$ifn")
            done
            gk="net.$PI_FAM.conf.*.$PI_NAME"
            if ((${#off[@]})); then bad+=("${k%%.conf.*}: $PI_NAME is not $v on ${off[*]:0:4}")
            elif [[ ${SYSCTL_CFG[$gk]:-} != "$v" ]]; then bad+=("$PI_NAME not persisted for interfaces that already exist"); fi
        fi
    done
    if ((${#bad[@]})); then join_dot "${bad[@]}"; DETAIL=$JD; return 1; fi
    DETAIL="all values set$note_txt"
    return 0
}
apply_sysctl() {
    local kv k v al gk
    for kv in $1; do
        k=${kv%%=*} v=${kv#*=} al=0
        [[ $v == *+ ]] && v=${v%+} al=1
        # "N or stricter": keep a value that is already stricter instead of lowering it
        if ((al)) && sysctl_runtime "$k" && sysctl_ok "$SYSCTL_RT" "$v" 1; then v=$SYSCTL_RT; fi
        kv_edit "$F_SYSCTL" "${k//./\\.}" "$k = $v" "$MANAGED_HDR" || return 1
        sysctl_conflicts "$k" "$v" "$al" || return 1
        if sysctl_runtime "$k" && [[ $SYSCTL_RT != "$v" ]]; then
            undo_with "sysctl -q -w $k='$SYSCTL_RT' 2>/dev/null || true"
            do_cmd "set $k=$v now" sysctl -q -w "$k=$v"
        fi
        if sysctl_per_if "$k"; then
            gk="net.$PI_FAM.conf.*.$PI_NAME"
            kv_edit "$F_SYSCTL" "net[.]${PI_FAM}[.]conf[.][*][.]${PI_NAME}" "$gk = $v" "$MANAGED_HDR" || return 1
            sysctl_set_ifaces "$PI_FAM" "$PI_NAME" "$v"
        fi
    done
    return 0
}
fix_sysctl() { echo "Writes the values to $F_SYSCTL (sorted last so it wins) and sets them on the running kernel, including the network interfaces that already exist. A line in a later file, /etc/sysctl.conf or UFW's own sysctl file that would set the value back is commented out."; }

# ---- sshd ----------------------------------------------------------------------
SSH_WEAK_CIPHERS="3des-cbc aes128-cbc aes192-cbc aes256-cbc arcfour arcfour128 arcfour256 blowfish-cbc cast128-cbc rijndael-cbc@lysator.liu.se"
SSH_WEAK_MACS="hmac-md5 hmac-md5-96 hmac-ripemd160 hmac-sha1 hmac-sha1-96 umac-64@openssh.com hmac-md5-etm@openssh.com hmac-md5-96-etm@openssh.com hmac-ripemd160-etm@openssh.com hmac-sha1-etm@openssh.com hmac-sha1-96-etm@openssh.com umac-64-etm@openssh.com"
SSH_WEAK_KEX="diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1"
SSH_PREF_CIPHERS="aes256-gcm@openssh.com aes128-gcm@openssh.com chacha20-poly1305@openssh.com aes256-ctr aes192-ctr aes128-ctr"
SSH_PREF_MACS="hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com umac-128-etm@openssh.com hmac-sha2-512 hmac-sha2-256 umac-128@openssh.com"
SSH_PREF_KEX="mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp521 ecdh-sha2-nistp384 ecdh-sha2-nistp256 diffie-hellman-group-exchange-sha256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group14-sha256"

ssh_supported_list() { # query-type preferred-list → comma list of the supported ones
    local q=$1 a out=() sup
    sup=" $(ssh -Q "$q" 2>/dev/null | tr '\n' ' ') "
    for a in $2; do [[ $sup == *" $a "* ]] && out+=("$a"); done
    local IFS=,
    echo "${out[*]}"
}

# spec: key|op|value|Config line
sshd_check() {
    local key=$1 op=$2 want=$3 have=${SSHD[$1]:-}
    have=${have,,}
    case $op in
        eq) [[ $have == "${want,,}" ]] ;;
        in) [[ ",${want,,}," == *",$have,"* ]] ;;
        range) [[ $have =~ ^[0-9]+ ]] && ((${BASH_REMATCH[0]} >= ${want%-*} && ${BASH_REMATCH[0]} <= ${want#*-})) ;;
        gt0) [[ $have =~ ^[0-9]+$ ]] && ((have > 0)) ;;
        nonempty) [[ -n $have && $have != none ]] ;;
        noweak)
            local a
            for a in ${have//,/ }; do [[ " $want " == *" $a "* ]] && return 1; done
            return 0 ;;
        startups)
            local IFS=: a b
            read -r -a a <<<"$have"
            read -r -a b <<<"$want"
            [[ ${#a[@]} -eq 3 ]] && ((a[0] <= b[0] && a[1] <= b[1] && a[2] <= b[2])) ;;
        *) return 1 ;;
    esac
}
audit_sshd() {
    case $SSHD_STATE in
        absent) DETAIL="openssh-server not installed"; return 3 ;;
        error) DETAIL="sshd -T failed (run as root, check host keys)"; return 2 ;;
    esac
    local spec key op want line bad=() shown=() own=0 ov now
    IFS=';' read -ra _specs <<<"$1"
    for spec in "${_specs[@]}"; do
        IFS='|' read -r key op want line <<<"$spec"
        # you chose to allow forwarding: the single switches are then left to your own sshd configuration
        [[ $key != disableforwarding && ${OVR[$CUR_ID:disableforwarding]:-} == no ]] && continue
        if [[ -z ${SSHD[$key]+x} ]]; then bad+=("$key unknown to this sshd"); continue; fi
        ov=${OVR[$CUR_ID:$key]:-}
        if [[ -n $ov ]]; then # you chose your own value for this one
            now=${SSHD[$key],,}
            [[ $now == without-password ]] && now=prohibit-password
            if [[ $now != "${ov,,}" ]]; then bad+=("$key=$now, your value $ov is not applied yet"); continue; fi
            if sshd_check "$key" "$op" "$want"; then shown+=("$key=$ov (your value)")
            else bad+=("$key=$ov is your own value, outside what CIS asks"); ((own++)); fi
            continue
        fi
        if [[ $op == noweak ]]; then
            local w=() a
            for a in ${SSHD[$key]//,/ }; do [[ " $want " == *" $a "* ]] && w+=("$a"); done
            ((${#w[@]})) && bad+=("weak: ${w[*]}") && continue
            shown+=("$key ok")
        else
            sshd_check "$key" "$op" "$want" || { bad+=("$key=${SSHD[$key]}"); continue; }
            shown+=("$key=${SSHD[$key]}")
        fi
    done
    ((own && own == ${#bad[@]})) && CUSTOM=1
    if ((${#bad[@]})); then DETAIL="${bad[*]}"; return 1; fi
    DETAIL="${shown[*]}"
    return 0
}
ensure_ssh_include() {
    local main=/etc/ssh/sshd_config
    [[ -f $main ]] || return 0
    grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$main" && return 0
    write_file "$main" "Include /etc/ssh/sshd_config.d/*.conf"$'\n'"$(<"$main")"
}
apply_sshd() {
    [[ $SSHD_STATE == absent ]] && { note "  ⚠ openssh-server is not installed — nothing to do"; return 0; }
    ensure_ssh_include || return 1
    local spec key op want line
    IFS=';' read -ra _specs <<<"$1"
    for spec in "${_specs[@]}"; do
        IFS='|' read -r key op want line <<<"$spec"
        case $line in
            "Ciphers AUTO") line="Ciphers $(ssh_supported_list cipher "$SSH_PREF_CIPHERS")" ;;
            "MACs AUTO") line="MACs $(ssh_supported_list mac "$SSH_PREF_MACS")" ;;
            "KexAlgorithms AUTO") line="KexAlgorithms $(ssh_supported_list kex "$SSH_PREF_KEX")" ;;
        esac
        [[ -n ${OVR[$CUR_ID:$key]:-} ]] && line="${line%% *} ${OVR[$CUR_ID:$key]}" # your own value
        if [[ $key != disableforwarding && ${OVR[$CUR_ID:disableforwarding]:-} == no ]]; then
            kv_remove "$F_SSHD" "${line%% *}" || return 1 # forwarding allowed by you: take our line out again
            continue
        fi
        kv_edit "$F_SSHD" "${line%% *}" "$line" "$MANAGED_HDR" || return 1
    done
    flag sshd
}
fix_sshd() { echo "Sets the option in $F_SSHD (read before sshd_config, so it wins), validates with 'sshd -t' and reloads ssh. A failed validation rolls the file back."; }

# ---- file permissions ----------------------------------------------------------
# spec: path|maxmode|owner[,owner]|group[,group]
audit_perm() {
    local path max owners groups m u g bad=() any=0 spec f
    IFS=';' read -ra _specs <<<"$1"
    for spec in "${_specs[@]}"; do
        IFS='|' read -r path max owners groups <<<"$spec"
        for f in $path; do
            [[ -e $f ]] || continue
            any=1
            read -r m u g < <(stat -Lc '%a %U %G' "$f")
            ((8#$m & ~8#$max)) && bad+=("${f##*/}=$m")
            [[ ",$owners," == *",$u,"* ]] || bad+=("${f##*/} owner $u")
            [[ ",$groups," == *",$g,"* ]] || bad+=("${f##*/} group $g")
        done
    done
    ((any)) || { DETAIL="not present"; return 3; }
    if ((${#bad[@]})); then DETAIL="${bad[*]}"; return 1; fi
    DETAIL="mode/owner ok"
    return 0
}
apply_perm() {
    local path max owners groups m u g spec f
    IFS=';' read -ra _specs <<<"$1"
    for spec in "${_specs[@]}"; do
        IFS='|' read -r path max owners groups <<<"$spec"
        for f in $path; do
            [[ -e $f ]] || continue
            read -r m u g < <(stat -Lc '%a %U %G' "$f")
            ((8#$m & ~8#$max)) && set_mode "$f" "$(printf '%o' $((8#$m & 8#$max)))"
            [[ ",$owners," == *",$u,"* ]] || u=${owners%%,*}
            [[ ",$groups," == *",$g,"* ]] || g=${groups%%,*}
            set_owner "$f" "$u:$g"
        done
    done
}
fix_perm() { echo "Removes excess permission bits (never adds any) and corrects owner/group."; }

# ---- packages & services -------------------------------------------------------
audit_pkg_absent() { # "pkg pkg|unit"
    local pkgs=${1%%|*} unit="" p found=()
    [[ $1 == *"|"* ]] && unit=${1#*|}
    for p in $pkgs; do pkg_installed "$p" && found+=("$p"); done
    if ((${#found[@]})); then
        DETAIL="installed: ${found[*]}"
        if [[ -n $unit ]] && systemctl is-active --quiet $unit 2>/dev/null; then
            DETAIL+=" · service running"
            INUSE=1
        fi
        return 1
    fi
    DETAIL="not installed"
    return 0
}
apply_pkg_absent() {
    local pkgs=${1%%|*} unit=""
    [[ $1 == *"|"* ]] && unit=${1#*|}
    [[ -n $unit ]] && { undo_none; do_cmd "stop $unit" systemctl stop $unit 2>/dev/null; }
    # shellcheck disable=SC2086
    apt_purge $pkgs
}
fix_pkg_absent() { echo "Stops the service and removes the package(s) with apt. When you apply, you choose whether configuration and data are kept (the default, so a reinstall brings the service back as it was) or deleted for good."; }

audit_pkg_present() {
    local p miss=()
    for p in $1; do pkg_installed "$p" || miss+=("$p"); done
    if ((${#miss[@]})); then DETAIL="missing: ${miss[*]}"; return 1; fi
    DETAIL="installed"
    return 0
}
apply_pkg_present() {
    # shellcheck disable=SC2086
    apt_install $1 || return 1
    [[ " $1 " == *" ufw "* ]] && { ufw_sysctl_sync || return 1; }
    return 0
}
fix_pkg_present() { echo "Installs the package(s) with apt."; }

audit_svc() {
    local u=$1
    if ! systemctl cat "$u" >/dev/null 2>&1; then DETAIL="$u not installed"; return 1; fi
    local en act
    en=$(systemctl is-enabled "$u" 2>/dev/null) act=$(systemctl is-active "$u" 2>/dev/null)
    DETAIL="$en · $act"
    [[ $en == @(enabled|static|alias|indirect) && $act == active ]]
}
apply_svc() { svc_enable_now "$1"; }
fix_svc() { echo "Enables and starts the unit with systemctl."; }

audit_svc_masked() {
    local u=$1 st
    systemctl cat "$u" >/dev/null 2>&1 || { DETAIL="not installed"; return 0; }
    st=$(systemctl is-enabled "$u" 2>/dev/null)
    if [[ $st == masked ]]; then DETAIL="masked"; return 0; fi
    if systemctl is-active --quiet "$u"; then DETAIL="$st · running"; INUSE=1; return 1; fi
    [[ $st == @(disabled|static) ]] && { DETAIL="$st · inactive"; return 0; }
    DETAIL="$st"
    return 1
}
apply_svc_masked() {
    local inv="systemctl unmask $1"
    if ((!DRY_RUN)); then
        systemctl is-enabled --quiet "$1" 2>/dev/null && inv+="; systemctl enable $1"
        systemctl is-active --quiet "$1" 2>/dev/null && inv+="; systemctl start $1"
    fi
    undo_with "$inv"
    do_cmd "stop and mask $1" systemctl --now mask "$1"
}
fix_svc_masked() { echo "Stops and masks the unit so it cannot be started."; }

# ---- key/value config files ----------------------------------------------------
# args: "files^writefile^header^key|op|val|line|default;..."
kv_effective() { # key files... → KV_VAL (last wins), KV_SET 0/1
    local key=${1,,} f line k v
    shift
    KV_VAL="" KV_SET=0
    for f in "$@"; do
        [[ -r $f ]] || continue
        while IFS= read -r line; do
            line=${line%%#*}
            [[ $line =~ ^[[:space:]]*([A-Za-z0-9_.-]+)[[:space:]]*(=|[[:space:]])?[[:space:]]*(.*)$ ]] || continue
            k=${BASH_REMATCH[1],,} v=${BASH_REMATCH[3]}
            v=${v%"${v##*[![:space:]]}"}
            [[ $k == "$key" ]] && KV_VAL=$v KV_SET=1
        done <"$f"
    done
}
kv_check() { # op want value
    local op=$1 want=$2 v=${3,,}
    case $op in
        eq) [[ $v == "${want,,}" ]] ;;
        in) [[ ",${want,,}," == *",$v,"* ]] ;;
        le) [[ $v =~ ^-?[0-9]+$ ]] && ((v <= want)) ;;
        ge) [[ $v =~ ^-?[0-9]+$ ]] && ((v >= want)) ;;
        range) [[ $v =~ ^[0-9]+$ ]] && ((v >= ${want%-*} && v <= ${want#*-})) ;;
        flag) true ;;
        *) false ;;
    esac
}
audit_kv() {
    local files write header specs spec key op want line dflt bad=() ok=() own=0 ov
    IFS='^' read -r files write header specs <<<"$1"
    # shellcheck disable=SC2206
    local flist=($files)
    IFS=';' read -ra _specs <<<"$specs"
    ((${#_specs[@]})) || { DETAIL="internal: no rule"; return 2; }
    for spec in "${_specs[@]}"; do
        IFS='|' read -r key op want line dflt <<<"$spec"
        kv_effective "$key" "${flist[@]}"
        ov=${OVR[$CUR_ID:${key,,}]:-}
        if [[ -n $ov ]]; then # you chose your own value for this one
            if ((KV_SET == 0)) || [[ ${KV_VAL,,} != "${ov,,}" ]]; then bad+=("$key=${KV_VAL:-unset}, your value $ov is not applied yet"); continue; fi
            if kv_check "$op" "$want" "$KV_VAL"; then ok+=("$key=$KV_VAL (your value)")
            else bad+=("$key=$KV_VAL is your own value, outside what CIS asks"); ((own++)); fi
            continue
        fi
        if ((KV_SET == 0)); then
            if [[ -n $dflt ]] && kv_check "$op" "$want" "$dflt"; then ok+=("$key=$dflt (default)"); continue; fi
            bad+=("$key unset")
            continue
        fi
        if kv_check "$op" "$want" "$KV_VAL"; then ok+=("$key${KV_VAL:+=$KV_VAL}"); else bad+=("$key=$KV_VAL"); fi
    done
    ((own && own == ${#bad[@]})) && CUSTOM=1
    if ((${#bad[@]})); then DETAIL="${bad[*]}"; return 1; fi
    DETAIL="${ok[*]}"
    return 0
}
apply_kv() {
    local files write header specs spec key op want line dflt
    IFS='^' read -r files write header specs <<<"$1"
    header=${header//\\n/$'\n'}
    IFS=';' read -ra _specs <<<"$specs"
    for spec in "${_specs[@]}"; do
        IFS='|' read -r key op want line dflt <<<"$spec"
        line=${line//@EMAIL@/$ADMIN_EMAIL}
        local ov=${OVR[$CUR_ID:${key,,}]:-}
        [[ -n $ov ]] && line=$(sed -E "s/[^=[:space:]]+[[:space:]]*\$/$ov/" <<<"$line") # your own value
        kv_edit "$write" "$key" "$line" "$header" || return 1
        # a key set in the main file would be overridden by our drop-in, but keep it tidy
    done
    case $write in
        *journald*) flag journald ;;
        /etc/audit/auditd.conf) flag auditd ;;
    esac
}
fix_kv() { echo "Sets the key in the relevant configuration file, keeping one active line and commenting out duplicates."; }

# ---- kernel command line (GRUB) ------------------------------------------------
grub_cfg_params() {
    local f
    GRUB_PARAMS=""
    for f in /etc/default/grub /etc/default/grub.d/*.cfg; do
        [[ -r $f ]] && GRUB_PARAMS+=" $(grep -E '^[[:space:]]*GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$f" | sed -E 's/^[^=]+=//; s/["'"'"']//g; s/\$GRUB_CMDLINE_LINUX(_DEFAULT)?//g')"
    done
    GRUB_PARAMS=" ${GRUB_PARAMS//$'\n'/ } "
}
audit_grub() {
    if ! have update-grub && [[ ! -f /etc/default/grub ]]; then DETAIL="GRUB not used on this system"; return 3; fi
    grub_cfg_params
    local p miss=() pend=() cmd=" $(</proc/cmdline) "
    for p in $1; do
        if [[ $GRUB_PARAMS != *" $p "* ]]; then miss+=("$p")
        elif [[ $cmd != *" $p "* ]]; then pend+=("$p"); fi
    done
    if ((${#miss[@]})); then DETAIL="missing: ${miss[*]}"; return 1; fi
    if ((${#pend[@]})); then DETAIL="configured, active after reboot: ${pend[*]}"; return 4; fi
    DETAIL="active: $1"
    return 0
}
apply_grub() {
    local cur="" p existing=""
    [[ -f $F_GRUB ]] && existing=$(sed -nE 's/^GRUB_CMDLINE_LINUX="\$GRUB_CMDLINE_LINUX (.*)"$/\1/p' "$F_GRUB" | head -1)
    cur=" $existing "
    for p in $1; do [[ $cur == *" $p "* ]] || cur+=" $p"; done
    cur=$(echo $cur)
    write_file "$F_GRUB" "$MANAGED_HDR"$'\n'"GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX $cur\""
    flag grub
}
fix_grub() { echo "Adds the kernel parameters via $F_GRUB (your existing GRUB settings are kept) and runs update-grub. Takes effect after a reboot."; }

# =================================================================================
#  Custom controls (kind "fn").  audit_x_NAME / apply_x_NAME / FIX[NAME]
#  A control without apply_x_NAME is review-only (shown, never selectable).
# =================================================================================
declare -A FIX=()
uid_min() { awk '/^[[:space:]]*UID_MIN/{print $2; f=1} END{if(!f) print 1000}' /etc/login.defs 2>/dev/null; }
valid_shells() { grep -Ev '^[[:space:]]*(#|$)' /etc/shells 2>/dev/null | grep -v nologin; }
interactive_users() { # name:uid:home
    local shells
    shells="|$(valid_shells | paste -sd'|')|"
    awk -F: -v s="$shells" -v m="$(uid_min)" '($3>=m || $3==0) && index(s, "|" $7 "|") {print $1":"$3":"$6}' /etc/passwd
}
list_short() { # array items → "a, b, c (+N more)"
    local n=$# out
    if ((n > 4)); then out="${1}, ${2}, ${3}, ${4} (+$((n - 4)) more)"; else local IFS=,; out="$*"; out=${out//,/, }; fi
    echo "$out"
}
BANNER_TEXT="******************************************************************************
  WARNING: Authorised access only. All activity on this system is logged and
  monitored. By logging in you confirm that you are authorised to use this
  system and agree to comply with all applicable policies. Unauthorised use
  is prohibited and may be prosecuted.
******************************************************************************"

# ---- 1.1.2 mount options --------------------------------------------------------
audit_mount() { # "path|opt,opt"
    local p=${1%%|*} want=${1#*|} opts o miss=()
    opts=$(findmnt -kn -o OPTIONS --mountpoint "$p" 2>/dev/null | head -1)
    if [[ -z $opts ]]; then DETAIL="$p is not a separate partition (needs repartitioning)"; return 2; fi
    for o in ${want//,/ }; do [[ ",$opts," == *",$o,"* ]] || miss+=("$o"); done
    if ((${#miss[@]})); then DETAIL="missing: ${miss[*]}"; return 1; fi
    DETAIL="mounted with $want"
    return 0
}
apply_mount() {
    local p=${1%%|*} want=${1#*|} cur new
    if ! findmnt -kn --mountpoint "$p" >/dev/null 2>&1; then note "  ⚠ $p is not a separate partition — repartition manually"; return 1; fi
    cur=$(</etc/fstab)
    if awk -v p="$p" '$2==p{f=1} END{exit !f}' <<<"$cur"; then
        new=$(awk -v p="$p" -v w="$want" 'BEGIN{OFS="\t"} $2==p && $1 !~ /^#/ {
                n=split(w, a, ","); for(i=1;i<=n;i++) if (("," $4 ",") !~ ("," a[i] ",")) $4=$4 "," a[i]; print; next } {print}' <<<"$cur")
        write_file /etc/fstab "$new"
    elif [[ $p == /dev/shm ]]; then
        write_file /etc/fstab "$cur"$'\n'"tmpfs	/dev/shm	tmpfs	defaults,rw,nosuid,nodev,noexec,relatime	0	0"
    elif [[ $p == /tmp ]] && systemctl cat tmp.mount >/dev/null 2>&1; then
        write_file /etc/systemd/system/tmp.mount.d/60-cis-hardening.conf "$MANAGED_HDR
[Mount]
Options=mode=1777,strictatime,nosuid,nodev,noexec,size=50%%,nr_inodes=1m"
        undo_none
        do_cmd "reload systemd" systemctl daemon-reload
    else
        note "  ⚠ $p is mounted but not listed in /etc/fstab — add the options manually"
        return 1
    fi
    undo_none # after an undo the old options return at the next remount or reboot
    do_cmd "remount $p" mount -o "remount,$want" "$p" || note "    ⚠ will take effect after reboot"
}
FIX[mount]="Adds the missing options to the /etc/fstab entry (or a systemd drop-in for tmp.mount) and remounts."

# ---- 1.3 AppArmor ---------------------------------------------------------------
aa_stats() {
    AA_OUT=$(timeout 20 aa-status 2>/dev/null || timeout 20 apparmor_status 2>/dev/null) || return 1
    AA_LOADED=$(grep -oE '^[0-9]+ profiles are loaded' <<<"$AA_OUT" | cut -d' ' -f1)
    AA_COMPLAIN=$(grep -oE '^[0-9]+ profiles are in complain mode' <<<"$AA_OUT" | cut -d' ' -f1)
    AA_UNCONF=$(grep -oE '^[0-9]+ processes are unconfined but have a profile defined' <<<"$AA_OUT" | cut -d' ' -f1)
}
audit_x_aa_loaded() {
    if in_container; then DETAIL="managed by the container host"; return 3; fi
    aa_stats || { DETAIL="AppArmor not running"; return 1; }
    if ((${AA_LOADED:-0} == 0)); then DETAIL="no profiles loaded"; return 1; fi
    if ((${AA_UNCONF:-0} > 0)); then DETAIL="$AA_UNCONF process(es) unconfined despite a profile — restart them"; return 1; fi
    DETAIL="$AA_LOADED profiles loaded"
    return 0
}
apply_x_aa_loaded() {
    apt_install apparmor apparmor-utils || return 1
    svc_enable_now apparmor
    note "  ℹ processes started before AppArmor stay unconfined until restarted (or reboot)"
}
FIX[aa_loaded]="Installs AppArmor, enables the service and loads all profiles."
audit_x_aa_enforce() {
    if in_container; then DETAIL="managed by the container host"; return 3; fi
    aa_stats || { DETAIL="AppArmor not running"; return 1; }
    if ((${AA_COMPLAIN:-0} > 0)); then DETAIL="$AA_COMPLAIN profile(s) in complain mode"; return 1; fi
    DETAIL="all ${AA_LOADED:-0} profiles enforcing"
    return 0
}
apply_x_aa_enforce() {
    apt_install apparmor-utils || return 1
    do_cmd "set all profiles to enforce" sh -c 'aa-enforce /etc/apparmor.d/* 2>&1 | grep -v "^Setting" || true'
}
FIX[aa_enforce]="Runs aa-enforce on every profile in /etc/apparmor.d."

# ---- 1.4 bootloader -------------------------------------------------------------
audit_x_grub_pw() {
    [[ -f /boot/grub/grub.cfg ]] || { DETAIL="GRUB not used"; return 3; }
    if grep -q '^[[:space:]]*set superusers' /boot/grub/grub.cfg && grep -q 'password_pbkdf2' /boot/grub/grub.cfg; then
        DETAIL="superuser and PBKDF2 password set"; return 0
    fi
    DETAIL="no GRUB password — set one with grub-mkpasswd-pbkdf2 in /etc/grub.d/40_custom"
    return 2
}

# ---- 1.5 process hardening ------------------------------------------------------
audit_x_coredump() {
    local bad=()
    grep -Phqs '^\s*\*\s+hard\s+core\s+0\b' /etc/security/limits.conf /etc/security/limits.d/*.conf || bad+=("no '* hard core 0'")
    audit_sysctl "fs.suid_dumpable=0" || bad+=("$DETAIL")
    if pkg_installed systemd-coredump; then
        kv_effective Storage /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf
        [[ ${KV_VAL,,} == none ]] || bad+=("coredump Storage=${KV_VAL:-default}")
    fi
    if ((${#bad[@]})); then DETAIL="${bad[*]}"; return 1; fi
    DETAIL="core dumps restricted"
    return 0
}
apply_x_coredump() {
    write_file "$F_LIMITS" "$MANAGED_HDR"$'\n'"*    hard    core    0"
    apply_sysctl "fs.suid_dumpable=0"
    if pkg_installed systemd-coredump; then
        write_file /etc/systemd/coredump.conf.d/60-cis-hardening.conf "[Coredump]"$'\n'"Storage=none"$'\n'"ProcessSizeMax=0"
    fi
}
FIX[coredump]="Sets '* hard core 0' in $F_LIMITS, fs.suid_dumpable=0 and disables systemd-coredump storage."

audit_x_apport() {
    is_ubuntu || { DETAIL="Ubuntu only"; return 3; }
    pkg_installed apport || { DETAIL="not installed"; return 0; }
    kv_effective enabled /etc/default/apport
    if [[ $KV_VAL == 0 ]] && ! systemctl is-active --quiet apport; then DETAIL="disabled"; return 0; fi
    DETAIL="apport enabled"
    return 1
}
apply_x_apport() {
    kv_edit /etc/default/apport "enabled" "enabled=0"
    if systemctl is-enabled --quiet apport.service 2>/dev/null; then undo_with "systemctl enable --now apport.service"; else undo_none; fi
    do_cmd "stop apport" systemctl --now disable apport.service
}
FIX[apport]="Sets enabled=0 in /etc/default/apport and stops the service."

# ---- 1.6 banners -----------------------------------------------------------------
banner_check() {
    local f=$1 os
    [[ -e $f ]] || { DETAIL="not present"; return 3; }
    os=$(. /etc/os-release && echo "$ID")
    if grep -Eqi "(\\\\v|\\\\r|\\\\m|\\\\s|$os)" "$f"; then DETAIL="reveals OS/kernel details"; return 1; fi
    [[ -s $f || $f == /etc/motd ]] || { DETAIL="empty"; return 1; }
    DETAIL="no system details"
    return 0
}
audit_x_motd() { banner_check /etc/motd; }
apply_x_motd() { write_file /etc/motd "$BANNER_TEXT" 0644; }
audit_x_issue() { banner_check /etc/issue; }
apply_x_issue() { write_file /etc/issue "$BANNER_TEXT" 0644; }
audit_x_issue_net() { banner_check /etc/issue.net; }
apply_x_issue_net() { write_file /etc/issue.net "$BANNER_TEXT" 0644; }
FIX[motd]="Replaces the file with a neutral 'authorised access only' warning."
FIX[issue]=${FIX[motd]}
FIX[issue_net]=${FIX[motd]}

# ---- 2.1 services ---------------------------------------------------------------
audit_x_mta_local() {
    local l
    l=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ':(25|465|587)$' | grep -Ev '^(127\.|\[::1\]|::1)')
    if [[ -n $l ]]; then DETAIL="listening on ${l//$'\n'/ }"; return 1; fi
    DETAIL="no external mail listener"
    return 0
}
apply_x_mta_local() {
    if pkg_installed postfix; then
        local old
        old=$(postconf -h inet_interfaces 2>/dev/null)
        undo_with "postconf -e 'inet_interfaces=${old:-all}'; systemctl restart postfix"
        do_cmd "postfix loopback-only" postconf -e inet_interfaces=loopback-only && { undo_none; do_cmd "restart postfix" systemctl restart postfix; }
    else
        note "  ⚠ only Postfix is handled automatically — restrict your MTA to localhost manually"
        return 1
    fi
}
FIX[mta_local]="Sets Postfix inet_interfaces=loopback-only and restarts it."

audit_x_timesync() {
    local act=() u
    for u in chrony systemd-timesyncd ntp ntpsec openntpd; do
        systemctl is-active --quiet "$u" 2>/dev/null && act+=("$u")
    done
    if ((${#act[@]} == 1)); then DETAIL="${act[0]} active"; return 0; fi
    if ((${#act[@]} == 0)); then DETAIL="no time sync daemon running"; return 1; fi
    DETAIL="several active: ${act[*]}"
    return 1
}
apply_x_timesync() {
    if systemctl is-active --quiet chrony 2>/dev/null; then
        if systemctl is-active --quiet systemd-timesyncd; then
            undo_with "systemctl unmask systemd-timesyncd; systemctl enable --now systemd-timesyncd"
            do_cmd "disable timesyncd (chrony is active)" systemctl --now mask systemd-timesyncd
        fi
        return 0
    fi
    if pkg_installed chrony; then svc_enable_now chrony; return; fi
    systemctl cat systemd-timesyncd >/dev/null 2>&1 || apt_install systemd-timesyncd || return 1
    svc_enable_now systemd-timesyncd
}
FIX[timesync]="Keeps exactly one time daemon: chrony if present, otherwise systemd-timesyncd."

cron_file_ok() { # file groups → 0 ok
    local f=$1 m u g
    read -r m u g < <(stat -Lc '%a %U %G' "$f")
    ((8#$m & ~8#640)) && return 1
    [[ $u == root && ",$2," == *",$g,"* ]]
}
audit_x_cron_allow() {
    pkg_installed cron || pkg_installed cronie || { DETAIL="cron not installed"; return 3; }
    [[ -f /etc/cron.allow ]] || { DETAIL="/etc/cron.allow missing"; return 1; }
    cron_file_ok /etc/cron.allow root,crontab || { DETAIL="/etc/cron.allow too permissive"; return 1; }
    [[ ! -f /etc/cron.deny ]] || cron_file_ok /etc/cron.deny root,crontab || { DETAIL="/etc/cron.deny too permissive"; return 1; }
    DETAIL="restricted to: $(paste -sd' ' /etc/cron.allow)"
    return 0
}
apply_x_cron_allow() {
    local grp=root content="root"
    getent group crontab >/dev/null && grp=crontab
    [[ -n $ADMIN_USER ]] && content+=$'\n'$ADMIN_USER
    [[ -f /etc/cron.allow ]] && content=$(sort -u <(printf '%s\n' "$content") /etc/cron.allow)
    write_file /etc/cron.allow "$content" 0640 "root:$grp" || return 1
    if [[ -f /etc/cron.deny ]]; then set_mode /etc/cron.deny 0640; fi
}
FIX[cron_allow]="Creates /etc/cron.allow (root + the admin running this script), mode 0640."
audit_x_at_allow() {
    pkg_installed at || { DETAIL="at not installed"; return 3; }
    [[ -f /etc/at.allow ]] || { DETAIL="/etc/at.allow missing"; return 1; }
    cron_file_ok /etc/at.allow root,daemon || { DETAIL="/etc/at.allow too permissive"; return 1; }
    DETAIL="restricted"
    return 0
}
apply_x_at_allow() {
    local content="root"
    [[ -n $ADMIN_USER ]] && content+=$'\n'$ADMIN_USER
    write_file /etc/at.allow "$content" 0640 "root:daemon"
}
FIX[at_allow]="Creates /etc/at.allow (root + admin), mode 0640."

# ---- 3.1 wireless ---------------------------------------------------------------
audit_x_wireless() {
    local w=(/sys/class/net/*/wireless) n=() i
    ((${#w[@]})) || { DETAIL="no wireless interfaces"; return 0; }
    for i in "${w[@]}"; do n+=("$(basename "$(dirname "$i")")"); done
    DETAIL="wireless: ${n[*]}"
    return 1
}
apply_x_wireless() {
    local i mods=()
    for i in /sys/class/net/*/wireless; do
        i=$(dirname "$i")
        mods+=("$(basename "$(readlink -f "$i/device/driver/module")")")
    done
    ((${#mods[@]})) || return 0
    apply_mod "$(printf '%s\n' "${mods[@]}" | sort -u | paste -sd' ')"
}
FIX[wireless]="Disables the kernel driver module of each wireless interface."

# ---- 4 UFW -----------------------------------------------------------------------
ssh_ports_all() {
    local p=("${SSH_PORTS[@]}")
    [[ -n ${SSH_CONNECTION:-} ]] && p+=("$(awk '{print $4}' <<<"$SSH_CONNECTION")")
    ((${#p[@]})) && printf '%s\n' "${p[@]}" | sort -un | paste -sd' '
}
ufw_added() { UFW_ADDED=$(timeout 20 ufw show added 2>/dev/null); }
audit_x_ufw_active() {
    pkg_installed ufw || { DETAIL="ufw not installed"; return 1; }
    local st
    st=$(timeout 20 ufw status 2>/dev/null | head -1)
    systemctl is-enabled --quiet ufw 2>/dev/null || { DETAIL="ufw.service not enabled · ${st#Status: }"; return 1; }
    [[ $st == "Status: active" ]] || { DETAIL="firewall inactive"; return 1; }
    DETAIL="active · enabled at boot"
    return 0
}
ufw_rule() { # "description" rule words... — adds a rule; an undo deletes it unless it was already there
    local desc=$1 core="" w
    shift
    for w in "$@"; do
        [[ $w == comment ]] && break
        core+="${core:+ }$w"
    done
    if ufw show added 2>/dev/null | sed 's/ comment .*//' | grep -qxF "ufw $core"; then undo_none; else undo_with "ufw delete $core"; fi
    do_cmd "$desc" ufw "$@"
}
ufw_old_default() { # INPUT|OUTPUT|FORWARD → the current default as a ufw word
    case $(sed -n "s/^DEFAULT_${1}_POLICY=\"\(.*\)\"/\1/p" /etc/default/ufw 2>/dev/null) in
        ACCEPT) echo allow ;; REJECT) echo reject ;; *) echo deny ;;
    esac
}
apply_x_ufw_active() {
    apt_install ufw || return 1
    local p ports
    ports=$(ssh_ports_all)
    if [[ -z $ports && -n ${SSH_CONNECTION:-} ]]; then note "  ✘ cannot determine the SSH port — refusing to enable the firewall"; return 1; fi
    for p in $ports; do ufw_rule "allow SSH on $p/tcp (rate-limited)" limit "$p/tcp" comment 'SSH (cis-hardening)'; done
    if [[ -n $EXTRA_PORTS ]]; then
        IFS=',' read -ra _xp <<<"$EXTRA_PORTS"
        for p in "${_xp[@]}"; do ufw_rule "allow $p" allow "$p" comment 'cis-hardening'; done
    fi
    ufw_sysctl_sync || return 1 # UFW applies its own sysctl file when it starts
    if systemctl is-enabled --quiet ufw 2>/dev/null; then undo_none; else undo_with "systemctl disable ufw"; fi
    do_cmd "enable ufw at boot" systemctl enable ufw
    # recorded last, so an undo switches the firewall off before it deletes the SSH rule
    if [[ $(ufw status 2>/dev/null | head -1) == "Status: active" ]]; then undo_none; else undo_with "ufw disable"; fi
    do_cmd "activate firewall" ufw --force enable
}
FIX[ufw_active]="Allows SSH (rate-limited, on the port sshd really uses) plus your extra ports, then enables UFW."
audit_x_ufw_loopback() {
    pkg_installed ufw || { DETAIL="ufw not installed"; return 1; }
    ufw_added
    local r miss=()
    for r in "allow in on lo" "allow out on lo" "deny in from 127.0.0.0/8"; do
        grep -qxF "ufw $r" <<<"$UFW_ADDED" || miss+=("$r")
    done
    if grep -q '^IPV6=yes' /etc/default/ufw 2>/dev/null; then grep -qxF "ufw deny in from ::1" <<<"$UFW_ADDED" || miss+=("deny in from ::1"); fi
    if ((${#miss[@]})); then DETAIL="missing: $(list_short "${miss[@]}")"; return 1; fi
    DETAIL="loopback rules present"
    return 0
}
apply_x_ufw_loopback() {
    apt_install ufw || return 1
    ufw_rule "allow in on lo" allow in on lo
    ufw_rule "allow out on lo" allow out on lo
    ufw_rule "deny spoofed 127.0.0.0/8" deny in from 127.0.0.0/8
    if grep -q '^IPV6=yes' /etc/default/ufw 2>/dev/null; then ufw_rule "deny spoofed ::1" deny in from ::1; fi
}
FIX[ufw_loopback]="Allows traffic on lo and drops packets claiming to come from 127.0.0.0/8 or ::1 on other interfaces."
audit_x_ufw_default() {
    pkg_installed ufw || { DETAIL="ufw not installed"; return 1; }
    local i o f
    i=$(sed -n 's/^DEFAULT_INPUT_POLICY="\(.*\)"/\1/p' /etc/default/ufw)
    o=$(sed -n 's/^DEFAULT_OUTPUT_POLICY="\(.*\)"/\1/p' /etc/default/ufw)
    f=$(sed -n 's/^DEFAULT_FORWARD_POLICY="\(.*\)"/\1/p' /etc/default/ufw)
    DETAIL="in=$i out=$o routed=$f"
    [[ $i == @(DROP|REJECT) && $o == @(DROP|REJECT) && $f == @(DROP|REJECT) ]] && return 0
    [[ $i == @(DROP|REJECT) && $f == @(DROP|REJECT) && $UFW_OUTGOING == allow ]] && DETAIL+=" (outgoing allowed by your setting; CIS asks for deny)"
    return 1
}
apply_x_ufw_default() {
    apt_install ufw || return 1
    undo_with "ufw default $(ufw_old_default INPUT) incoming"
    do_cmd "default deny incoming" ufw default deny incoming
    undo_with "ufw default $(ufw_old_default FORWARD) routed"
    do_cmd "default deny routed" ufw default deny routed
    if [[ $UFW_OUTGOING == deny ]]; then
        local r
        for r in 53 80/tcp 443/tcp 123/udp; do ufw_rule "allow out $r" allow out "$r"; done
        undo_with "ufw default $(ufw_old_default OUTPUT) outgoing"
        do_cmd "default deny outgoing" ufw default deny outgoing
    else
        undo_with "ufw default $(ufw_old_default OUTPUT) outgoing"
        do_cmd "default allow outgoing" ufw default allow outgoing
    fi
}
FIX[ufw_default]="Sets default deny for incoming and routed traffic; outgoing follows your setting (deny adds DNS, HTTP(S) and NTP exceptions)."
audit_x_ufw_ports() {
    pkg_installed ufw || { DETAIL="ufw not installed"; return 1; }
    ufw_added
    local open=() p
    while read -r p; do
        grep -Eq "ufw (allow|limit) ([^ ]* )?(in )?(.* )?${p%%/*}(/${p#*/})?( |$)" <<<"$UFW_ADDED" || open+=("$p")
    done < <(ss -tulnH 2>/dev/null | awk '{split($5,a,":"); port=a[length(a)]; addr=substr($5,1,length($5)-length(port)-1);
            if (addr !~ /^(127\.|\[::1\]|::1)/) print port "/" $1}' | sort -u)
    if ((${#open[@]})); then DETAIL="listening without a rule: $(list_short "${open[@]}")"; return 2; fi
    DETAIL="every listening port has a rule"
    return 0
}

# ---- 5.1 SSH files & access ------------------------------------------------------
audit_x_ssh_access() {
    [[ $SSHD_STATE == ok ]] || { DETAIL="sshd not available"; return 3; }
    local k
    for k in allowusers allowgroups denyusers denygroups; do
        [[ -n ${SSHD[$k]:-} ]] && { DETAIL="$k ${SSHD[$k]}"; return 0; }
    done
    DETAIL="any account with a password or key may log in"
    [[ -z $ADMIN_USER ]] && { DETAIL+=" (run via sudo from your admin account to fix)"; INUSE=1; }
    return 1
}
apply_x_ssh_access() {
    if [[ -z $ADMIN_USER ]]; then note "  ✘ run this script with sudo from your admin account so it can be added to '$SSH_GROUP'"; return 1; fi
    getent group "$SSH_GROUP" >/dev/null || { undo_with "groupdel $SSH_GROUP"; do_cmd "create group $SSH_GROUP" groupadd "$SSH_GROUP"; } || return 1
    id -nG "$ADMIN_USER" | tr ' ' '\n' | grep -qx "$SSH_GROUP" ||
        { undo_with "gpasswd -d $ADMIN_USER $SSH_GROUP"; do_cmd "add $ADMIN_USER to $SSH_GROUP" usermod -aG "$SSH_GROUP" "$ADMIN_USER"; } || return 1
    apply_sshd "allowgroups|nonempty||AllowGroups $SSH_GROUP"
}
FIX[ssh_access]="Creates the SSH group (default 'sshusers'), adds your admin account to it and sets AllowGroups."

# ---- 5.2 sudo -------------------------------------------------------------------
sudo_files() { printf '%s\n' /etc/sudoers; find /etc/sudoers.d -maxdepth 1 -type f ! -name '*~' ! -name '*.*' 2>/dev/null; }
sudo_grep() { grep -Ehi "$1" $(sudo_files) 2>/dev/null; }
sudo_set() { # key-regex line
    kv_compute "$F_SUDOERS" "$1" "$2" "$MANAGED_HDR"
    local tmp
    tmp=$(mktemp)
    printf '%s\n' "$KV_NEW" >"$tmp"
    if ! visudo -cqf "$tmp" >/dev/null 2>&1; then rm -f "$tmp"; note "  ✘ visudo rejected '$2'"; return 1; fi
    rm -f "$tmp"
    write_file "$F_SUDOERS" "$KV_NEW" 0440
}
audit_x_sudo_pty() {
    pkg_installed sudo || { DETAIL="sudo not installed"; return 1; }
    sudo_grep '^\s*Defaults\s+([^#]+,\s*)?!use_pty' >/dev/null && { DETAIL="!use_pty set"; return 1; }
    sudo_grep '^\s*Defaults\s+([^#]+,\s*)?use_pty' >/dev/null && { DETAIL="use_pty set"; return 0; }
    DETAIL="use_pty not set"
    return 1
}
apply_x_sudo_pty() { sudo_set 'Defaults[[:space:]]+use_pty' 'Defaults use_pty'; }
FIX[sudo_pty]="Adds 'Defaults use_pty' to $F_SUDOERS (validated with visudo)."
audit_x_sudo_log() {
    pkg_installed sudo || { DETAIL="sudo not installed"; return 1; }
    local l
    l=$(sudo_grep '^\s*Defaults\s+([^#]+,\s*)?logfile\s*=' | head -1)
    [[ -n $l ]] && { DETAIL="${l##*logfile=}"; return 0; }
    DETAIL="no sudo log file"
    return 1
}
apply_x_sudo_log() { sudo_set 'Defaults[[:space:]]+logfile' 'Defaults logfile="/var/log/sudo.log"'; }
FIX[sudo_log]="Adds 'Defaults logfile=\"/var/log/sudo.log\"' to $F_SUDOERS."
audit_x_sudo_nopasswd() {
    local l
    l=$(sudo_grep '^[^#].*NOPASSWD' | head -3)
    [[ -z $l ]] && { DETAIL="no NOPASSWD rules"; return 0; }
    DETAIL="NOPASSWD in use: ${l//$'\n'/ | }"
    return 2
}
audit_x_sudo_reauth() {
    local l
    l=$(sudo_grep '^[^#].*!authenticate' | head -3)
    [[ -z $l ]] && { DETAIL="re-authentication required"; return 0; }
    DETAIL="!authenticate found: ${l//$'\n'/ | }"
    return 2
}
audit_x_sudo_timeout() {
    local v ov=${OVR[$CUR_ID:timestamp_timeout]:-}
    v=$(sudo_timeout_now)
    if [[ -n $ov ]]; then
        if [[ $v != "$ov" ]]; then DETAIL="${v:-15} min, your value $ov is not applied yet"; return 1; fi
        if ((ov <= 15)); then DETAIL="$ov min (your value)"; return 0; fi
        CUSTOM=1
        DETAIL="$ov min is your own value, above the 15 that CIS asks"
        return 1
    fi
    if [[ -z $v ]]; then DETAIL="default (15 min)"; return 0; fi
    if ((v >= 0 && v <= 15)); then DETAIL="$v min"; return 0; fi
    DETAIL="timestamp_timeout=$v"
    return 1
}
apply_x_sudo_timeout() { sudo_set 'Defaults[[:space:]]+timestamp_timeout' "Defaults timestamp_timeout=$(param timestamp_timeout 15)"; }
FIX[sudo_timeout]="Sets 'Defaults timestamp_timeout=15' in $F_SUDOERS."
audit_x_su_restrict() {
    local l g
    l=$(grep -Ei '^\s*auth\s+(required|requisite)\s+pam_wheel\.so.*use_uid.*group=' /etc/pam.d/su 2>/dev/null | head -1)
    [[ -z $l ]] && { DETAIL="su is open to all users"; return 1; }
    g=$(grep -oE 'group=[^ ]+' <<<"$l") g=${g#group=}
    local members
    members=$(getent group "$g" | cut -d: -f4)
    [[ -n $members ]] && { DETAIL="group '$g' has members: $members (CIS expects it empty)"; return 2; }
    DETAIL="su limited to empty group '$g'"
    return 0
}
apply_x_su_restrict() {
    getent group sugroup >/dev/null || { undo_with "groupdel sugroup"; do_cmd "create empty group sugroup" groupadd sugroup; } || return 1
    kv_edit /etc/pam.d/su 'auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so' 'auth       required   pam_wheel.so use_uid group=sugroup'
}
FIX[su_restrict]="Creates an empty 'sugroup' and requires membership for su (admins keep using sudo)."

# ---- 5.3 PAM --------------------------------------------------------------------
pam_has() { grep -Eqs "$1" /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password; }
pam_update() { # profile... — enables PAM profiles. pam-auth-update rewrites the common-* files itself, so back them up.
    local f
    for f in /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive; do
        [[ -f $f ]] && backup_path "$f"
    done
    if [[ " $* " == *" unix "* ]]; then
        undo_last "env DEBIAN_FRONTEND=noninteractive pam-auth-update --package" # regenerate from the restored profile
    else
        undo_with "env DEBIAN_FRONTEND=noninteractive pam-auth-update --remove $*"
    fi
    do_cmd "pam-auth-update --enable $*" env DEBIAN_FRONTEND=noninteractive pam-auth-update --enable "$@"
}
audit_x_faillock() {
    pam_has 'pam_faillock\.so.*preauth' && pam_has 'pam_faillock\.so.*authfail' && grep -Eqs 'pam_faillock\.so' /etc/pam.d/common-account &&
        { DETAIL="enabled in common-auth / common-account"; return 0; }
    DETAIL="pam_faillock not in the PAM stack"
    return 1
}
apply_x_faillock() {
    write_file /usr/share/pam-configs/faillock "Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail" 0644
    write_file /usr/share/pam-configs/faillock_notify "Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so" 0644
    pam_update faillock faillock_notify
}
FIX[faillock]="Adds pam_faillock profiles under /usr/share/pam-configs and enables them with pam-auth-update."
audit_x_pwquality_on() {
    pam_has 'pam_pwquality\.so' && { DETAIL="enabled"; return 0; }
    DETAIL="pam_pwquality not in common-password"
    return 1
}
apply_x_pwquality_on() { apt_install libpam-pwquality && pam_update pwquality; }
FIX[pwquality_on]="Installs libpam-pwquality and enables its profile with pam-auth-update."
audit_x_pwhistory() {
    local l n
    l=$(grep -E '^\s*password\s+\S+\s+pam_pwhistory\.so' /etc/pam.d/common-password 2>/dev/null)
    [[ -z $l ]] && { DETAIL="pam_pwhistory not enabled"; return 1; }
    n=$(grep -oE 'remember=[0-9]+' <<<"$l" | cut -d= -f2)
    local ov=${OVR[$CUR_ID:remember]:-}
    if [[ -n $ov ]]; then
        if [[ $n != "$ov" ]]; then DETAIL="remember=${n:-unset}, your value $ov is not applied yet"; return 1; fi
        if ((ov < 24)); then CUSTOM=1; DETAIL="remember=$ov is your own value, below the 24 that CIS asks"; return 1; fi
    fi
    ((${n:-0} >= 24)) || { DETAIL="remember=${n:-unset}"; return 1; }
    grep -q enforce_for_root <<<"$l" || { DETAIL="enforce_for_root missing"; return 1; }
    grep -q use_authtok <<<"$l" || { DETAIL="use_authtok missing"; return 1; }
    DETAIL="remember=$n, enforced for root"
    return 0
}
apply_x_pwhistory() {
    write_file /usr/share/pam-configs/pwhistory "Name: pwhistory password history checking
Default: yes
Priority: 1024
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so remember=$(param remember 24) enforce_for_root try_first_pass use_authtok" 0644
    pam_update pwhistory
}
FIX[pwhistory]="Adds a pam_pwhistory profile (remember=24, enforce_for_root) and enables it."
pam_unix_profile_edit() { # sed-expression
    local f=/usr/share/pam-configs/unix new
    [[ -f $f ]] || return 1
    new=$(sed -E "$1" "$f")
    write_file "$f" "$new" && pam_update unix
}
audit_x_nullok() {
    local f
    f=$(grep -lEs 'pam_unix\.so.*\bnullok\b' /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account /etc/pam.d/common-session)
    [[ -n $f ]] && { DETAIL="nullok in ${f//$'\n'/ }"; return 1; }
    DETAIL="empty passwords rejected"
    return 0
}
apply_x_nullok() { pam_unix_profile_edit 's/[[:space:]]+nullok\b//g'; }
FIX[nullok]="Removes 'nullok' from the pam_unix profile and regenerates the common-* files."
audit_x_pam_hash() {
    local l
    l=$(grep -E '^\s*password\s+.*pam_unix\.so' /etc/pam.d/common-password 2>/dev/null)
    [[ -z $l ]] && { DETAIL="pam_unix password line not found"; return 2; }
    grep -Eq '\b(yescrypt|sha512)\b' <<<"$l" && { DETAIL="$(grep -oE '\b(yescrypt|sha512)\b' <<<"$l" | head -1)"; return 0; }
    DETAIL="weak or default hashing"
    return 1
}
apply_x_pam_hash() { pam_unix_profile_edit 's/\b(md5|bigcrypt|sha256|blowfish)\b/yescrypt/g; /pam_unix\.so/ { /yescrypt|sha512/! s/(pam_unix\.so[^\n]*obscure)/\1 yescrypt/ }'; }
FIX[pam_hash]="Switches pam_unix to yescrypt hashing."

# ---- 5.4 accounts ----------------------------------------------------------------
audit_x_inactive() {
    local v
    v=$(useradd -D 2>/dev/null | awk -F= '/^INACTIVE/{print $2}')
    local ov=${OVR[$CUR_ID:inactive]:-}
    if [[ -n $ov ]]; then
        if [[ $v != "$ov" ]]; then DETAIL="INACTIVE=${v:-unset}, your value $ov is not applied yet"; return 1; fi
        if ((ov > 45)); then CUSTOM=1; DETAIL="INACTIVE=$ov days is your own value, above the 45 that CIS asks"; return 1; fi
    fi
    if [[ $v =~ ^[0-9]+$ ]] && ((v <= 45)); then DETAIL="INACTIVE=$v days"; return 0; fi
    DETAIL="INACTIVE=${v:-unset}"
    return 1
}
apply_x_inactive() {
    local old v
    v=$(param inactive 45)
    old=$(useradd -D 2>/dev/null | awk -F= '/^INACTIVE/{print $2}')
    undo_with "useradd -D -f ${old:--1}"
    do_cmd "lock accounts $v days after password expiry" useradd -D -f "$v"
}
FIX[inactive]="Runs 'useradd -D -f 45' so expired accounts lock after 45 days (new accounts)."
audit_x_pw_future() {
    local now u bad=()
    now=$(($(date +%s) / 86400))
    while IFS=: read -r u _ last _; do
        [[ $last =~ ^[0-9]+$ ]] && ((last > now)) && bad+=("$u")
    done </etc/shadow
    ((${#bad[@]})) && { DETAIL="future change date: ${bad[*]}"; return 2; }
    DETAIL="all dates in the past"
    return 0
}
audit_x_uid0() {
    local u
    u=$(awk -F: '$3==0{print $1}' /etc/passwd | paste -sd' ')
    [[ $u == root ]] && { DETAIL="only root"; return 0; }
    DETAIL="UID 0: $u"
    return 2
}
audit_x_gid0() {
    local u
    u=$(awk -F: '$1!~/^(sync|shutdown|halt|operator)$/ && $4=="0"{print $1}' /etc/passwd | paste -sd' ')
    [[ $u == root ]] && { DETAIL="only root"; return 0; }
    DETAIL="primary GID 0: $u"
    return 2
}
audit_x_grp0() {
    local g
    g=$(awk -F: '$3=="0"{print $1}' /etc/group | paste -sd' ')
    [[ $g == root ]] && { DETAIL="only 'root'"; return 0; }
    DETAIL="GID 0 groups: $g"
    return 2
}
audit_x_root_access() {
    local s
    s=$(passwd -S root 2>/dev/null | awk '{print $2}')
    [[ $s == @(P|L) ]] && { DETAIL="root password $( [[ $s == L ]] && echo locked || echo set)"; return 0; }
    DETAIL="root has no password and is not locked"
    return 1
}
apply_x_root_access() { do_cmd "lock root password" passwd -l root; }
FIX[root_access]="Locks the root password (sudo keeps working)."
audit_x_root_path() {
    local d bad=() IFS=:
    [[ $PATH == *::* || $PATH == :* || $PATH == *: ]] && bad+=("empty entry")
    for d in $PATH; do
        [[ $d == . ]] && bad+=("'.' in PATH") && continue
        [[ -d $d ]] || continue
        [[ $(stat -Lc %U "$d") == root ]] || bad+=("$d not root-owned")
        (($(stat -Lc %a "$d" | sed 's/^/8#/') & 8#022)) && bad+=("$d group/world-writable")
    done
    ((${#bad[@]})) && { DETAIL="${bad[*]}"; return 2; }
    DETAIL="PATH is clean"
    return 0
}
weak_umask_in() { grep -Ehis '^\s*umask\s+[0-7]+' "$@" | awk '{u=$2; if (length(u)==3) u="0" u; print u}' |
    while read -r u; do (((8#$u & 8#027) != 8#027)) && echo "$u"; done | head -1; }
audit_x_root_umask() {
    local w
    w=$(weak_umask_in /root/.bash_profile /root/.bashrc /root/.profile)
    [[ -n $w ]] && { DETAIL="root umask $w"; return 1; }
    DETAIL="no weak umask"
    return 0
}
apply_x_root_umask() {
    local f
    for f in /root/.bash_profile /root/.bashrc /root/.profile; do
        if [[ -f $f && -n $(weak_umask_in "$f") ]]; then kv_edit "$f" "umask" "umask 0027" || return 1; fi
    done
    return 0
}
FIX[root_umask]="Changes weak umask lines in root's shell profiles to 0027."
sys_accounts() { awk -F: -v m="$(uid_min)" '$1!~/^(root|sync|shutdown|halt|nfsnobody)$/ && ($3<m || $3==65534) {print $1":"$7}' /etc/passwd; }
audit_x_sys_shell() {
    local shells bad=() u s
    shells=" $(valid_shells | paste -sd' ') "
    while IFS=: read -r u s; do [[ $shells == *" $s "* ]] && bad+=("$u"); done < <(sys_accounts)
    ((${#bad[@]})) && { DETAIL="login shell: $(list_short "${bad[@]}")"; return 1; }
    DETAIL="system accounts use nologin"
    return 0
}
apply_x_sys_shell() {
    local shells u s nl
    nl=$(command -v nologin || echo /usr/sbin/nologin)
    shells=" $(valid_shells | paste -sd' ') "
    while IFS=: read -r u s; do
        [[ $shells == *" $s "* ]] || continue
        undo_with "usermod -s $s $u"
        do_cmd "set nologin for $u" usermod -s "$nl" "$u"
    done < <(sys_accounts)
    return 0
}
FIX[sys_shell]="Sets the shell of system accounts (UID < UID_MIN, except root/sync/halt/shutdown) to nologin."
audit_x_sys_locked() {
    local shells bad=() u s st
    shells=" $(valid_shells | paste -sd' ') "
    while IFS=: read -r u _ _ _ _ _ s; do
        [[ $u == root || $shells == *" $s "* ]] && continue
        st=$(passwd -S "$u" 2>/dev/null | awk '{print $2}')
        [[ $st == L ]] || bad+=("$u")
    done </etc/passwd
    ((${#bad[@]})) && { DETAIL="not locked: $(list_short "${bad[@]}")"; return 1; }
    DETAIL="all non-login accounts locked"
    return 0
}
apply_x_sys_locked() {
    local shells u s st
    shells=" $(valid_shells | paste -sd' ') "
    while IFS=: read -r u _ _ _ _ _ s; do
        [[ $u == root || $shells == *" $s "* ]] && continue
        st=$(passwd -S "$u" 2>/dev/null | awk '{print $2}')
        [[ $st == L ]] || { undo_with "usermod -U $u"; do_cmd "lock $u" usermod -L "$u"; }
    done </etc/passwd
    return 0
}
FIX[sys_locked]="Locks the password of every account that has no valid login shell."
audit_x_nologin_shells() {
    grep -q '/nologin' /etc/shells 2>/dev/null && { DETAIL="nologin listed in /etc/shells"; return 1; }
    DETAIL="ok"
    return 0
}
apply_x_nologin_shells() { write_file /etc/shells "$(grep -v '/nologin' /etc/shells)"; }
FIX[nologin_shells]="Removes nologin entries from /etc/shells."
audit_x_tmout() {
    local f ov=${OVR[$CUR_ID:tmout]:-} now
    if [[ -n $ov ]]; then
        now=$(tmout_now)
        if [[ $now != "$ov" ]]; then DETAIL="idle timeout ${now:-not set}, your value $ov s is not applied yet"; return 1; fi
        if ((ov <= 900)); then DETAIL="TMOUT=$ov (your value)"; return 0; fi
        CUSTOM=1
        DETAIL="TMOUT=$ov is your own value, above the 900 that CIS asks"
        return 1
    fi
    for f in /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc; do
        [[ -r $f ]] || continue
        if grep -Eq '^\s*([^#]*;\s*)?TMOUT=([1-9][0-9]?|[1-8][0-9]{2}|900)\b' "$f" && grep -Eq '^\s*([^#]*;\s*)?readonly\s+TMOUT\b' "$f" &&
            grep -Eq '^\s*([^#]*;\s*)?export\s+TMOUT\b' "$f"; then
            DETAIL="set in $f"
            return 0
        fi
    done
    DETAIL="no shell idle timeout"
    return 1
}
apply_x_tmout() {
    write_file "$F_PROFILE_TMOUT" "$MANAGED_HDR
# CIS: close idle interactive shells after 15 minutes
case \$(readonly -p 2>/dev/null) in
  *\" TMOUT=\"*) ;;
  *) TMOUT=$(param tmout 900)
     readonly TMOUT
     export TMOUT ;;
esac" 0644
}
FIX[tmout]="Adds $F_PROFILE_TMOUT setting a read-only TMOUT=900."
audit_x_umask() {
    local v w
    kv_effective UMASK /etc/login.defs
    v=$KV_VAL
    [[ $v =~ ^[0-7]+$ ]] && (((8#$v & 8#027) == 8#027)) || { DETAIL="login.defs UMASK=${v:-unset}"; return 1; }
    w=$(weak_umask_in /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc /etc/login.defs)
    [[ -n $w ]] && { DETAIL="weak umask $w in shell profiles"; return 1; }
    DETAIL="UMASK $v"
    return 0
}
apply_x_umask() {
    kv_edit /etc/login.defs "UMASK" "UMASK		027"
    local f
    for f in /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc; do
        [[ $f == "$F_PROFILE_UMASK" ]] && continue
        [[ -n $(weak_umask_in "$f") ]] && kv_edit "$f" "umask" "umask 027"
    done
    write_file "$F_PROFILE_UMASK" "$MANAGED_HDR"$'\n'"umask 027" 0644
}
FIX[umask]="Sets UMASK 027 in /etc/login.defs and $F_PROFILE_UMASK, and tightens weaker umask lines."

# ---- 6.1 logging -----------------------------------------------------------------
audit_x_logperms() {
    [[ -d /var/log ]] || { DETAIL="no /var/log"; return 3; }
    local bad=()
    mapfile -t bad < <(find /var/log -xdev -type f -perm /0137 ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' ! -name 'faillog*' ! -name '*.journal*' 2>/dev/null)
    ((${#bad[@]})) && { DETAIL="${#bad[@]} file(s) too open: $(list_short "${bad[@]##*/}")"; return 1; }
    DETAIL="log files are 0640 or stricter"
    return 0
}
apply_x_logperms() {
    local f
    while read -r f; do set_mode "$f" "$(printf '%o' $((8#$(stat -c %a "$f") & 8#640)))"; done < <(find /var/log -xdev -type f -perm /0137 ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' ! -name 'faillog*' ! -name '*.journal*' 2>/dev/null)
}
FIX[logperms]="Removes group-write and all 'other' access from files under /var/log (wtmp/btmp/lastlog excepted)."

# ---- 6.2 auditd rules ----------------------------------------------------------------
AUDIT_RUNNING="" AUDIT_DISK=""
declare -A SYSCALLS=()
load_audit_facts() {
    AUDIT_RUNNING="" AUDIT_DISK="" SYSCALLS=()
    have auditctl && AUDIT_RUNNING=$(timeout 10 auditctl -l 2>/dev/null)
    AUDIT_DISK=$(cat_files "$F_AUDIT_RULES_DIR"/*.rules | tr -s ' \t' ' ')
    if have ausyscall; then
        local a n arch
        for a in b64 b32; do
            arch=$(uname -m)
            [[ $a == b32 ]] && case $arch in x86_64) arch=i386 ;; aarch64) arch=arm ;; *) continue ;; esac
            while read -r _ n; do SYSCALLS[$a:$n]=1; done < <(ausyscall "$arch" --dump 2>/dev/null | tail -n +2)
        done
    fi
}
arches() { case $(uname -m) in x86_64 | aarch64) echo "b64 b32" ;; *) echo "b64" ;; esac; }
sc_filter() { # arch "a,b,c" → supported subset (all when unknown)
    local a=$1 s out=()
    ((${#SYSCALLS[@]})) || { echo "$2"; return; }
    for s in ${2//,/ }; do [[ -n ${SYSCALLS[$a:$s]:-} ]] && out+=("$s"); done
    local IFS=,
    echo "${out[*]}"
}
sc_rule() { # key "syscalls" "extra filters"
    local a s
    for a in $(arches); do
        s=$(sc_filter "$a" "$2")
        [[ -n $s ]] && echo "-a always,exit -F arch=$a -S $s${3:+ $3} -k $1"
    done
}
watch_rule() { [[ -e $1 ]] && echo "-w $1 -p ${3:-wa} -k $2"; }
exec_rule() { [[ -e $1 ]] && echo "-a always,exit -F path=$1 -F perm=x -F auid>=$(uid_min) -F auid!=unset -k $2"; }
arule_content() {
    local k=$1 um a
    um=$(uid_min)
    case $k in
        scope) watch_rule /etc/sudoers scope; watch_rule /etc/sudoers.d scope ;;
        user_emulation) for a in $(arches); do echo "-a always,exit -F arch=$a -C euid!=uid -F auid!=unset -S execve -k user_emulation"; done ;;
        sudo_log_file) echo "-w /var/log/sudo.log -p wa -k sudo_log_file" ;;
        time-change)
            sc_rule time-change adjtimex,settimeofday ""
            sc_rule time-change clock_settime "-F a0=0x0"
            watch_rule /etc/localtime time-change ;;
        system-locale)
            sc_rule system-locale sethostname,setdomainname ""
            local f
            for f in /etc/issue /etc/issue.net /etc/hosts /etc/networks /etc/network /etc/netplan /etc/hostname; do watch_rule "$f" system-locale; done ;;
        privileged)
            fs_scan_wait
            local f
            for f in "${FS_SUID[@]}"; do echo "-a always,exit -F path=$f -F perm=x -F auid>=$um -F auid!=unset -k privileged"; done | sort -u ;;
        access)
            sc_rule access creat,open,openat,truncate,ftruncate "-F exit=-EACCES -F auid>=$um -F auid!=unset"
            sc_rule access creat,open,openat,truncate,ftruncate "-F exit=-EPERM -F auid>=$um -F auid!=unset" ;;
        identity)
            local f
            for f in /etc/group /etc/passwd /etc/gshadow /etc/shadow /etc/security/opasswd /etc/nsswitch.conf /etc/pam.conf /etc/pam.d; do watch_rule "$f" identity; done ;;
        perm_mod)
            sc_rule perm_mod chmod,fchmod,fchmodat,fchmodat2 "-F auid>=$um -F auid!=unset"
            sc_rule perm_mod chown,fchown,lchown,fchownat "-F auid>=$um -F auid!=unset"
            sc_rule perm_mod setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr "-F auid>=$um -F auid!=unset" ;;
        mounts) sc_rule mounts mount "-F auid>=$um -F auid!=unset" ;;
        session) watch_rule /var/run/utmp session; watch_rule /var/log/wtmp session; watch_rule /var/log/btmp session ;;
        logins) watch_rule /var/log/lastlog logins; echo "-w /var/run/faillock -p wa -k logins" ;;
        delete) sc_rule delete rename,unlink,unlinkat,renameat,renameat2 "-F auid>=$um -F auid!=unset" ;;
        MAC-policy) watch_rule /etc/apparmor MAC-policy; watch_rule /etc/apparmor.d MAC-policy ;;
        perm_chng)
            exec_rule /usr/bin/chcon perm_chng; exec_rule /usr/bin/setfacl perm_chng; exec_rule /usr/bin/chacl perm_chng
            exec_rule /usr/sbin/usermod usermod ;;
        kernel_modules)
            sc_rule kernel_modules init_module,finit_module,delete_module,create_module,query_module "-F auid>=$um -F auid!=unset"
            exec_rule /usr/bin/kmod kernel_modules ;;
    esac
}
arule_file() { echo "$F_AUDIT_RULES_DIR/50-cis-${1,,}.rules"; }
audit_arule() {
    have auditctl || { DETAIL="auditd not installed"; return 1; }
    local k=$1 exp l miss=0
    [[ $k == privileged ]] && fs_scan_wait # must run in this shell, not in $(...)
    exp=$(arule_content "$k")
    [[ -z $exp ]] && { DETAIL="nothing to audit on this system"; return 3; }
    while IFS= read -r l; do
        l=$(tr -s ' \t' ' ' <<<"$l")
        [[ $AUDIT_DISK == *"$l"* ]] || ((miss++))
    done <<<"$exp"
    ((miss)) && { DETAIL="$miss rule(s) missing on disk"; return 1; }
    grep -Eq "(-k |key=)$k( |$)" <<<"$AUDIT_RUNNING" || { DETAIL="on disk, not loaded (reboot or augenrules --load)"; return 4; }
    DETAIL="$(grep -c . <<<"$exp") rule(s) loaded"
    return 0
}
apply_arule() {
    local k=$1 c
    apt_install auditd audispd-plugins || return 1
    ((DRY_RUN)) || load_audit_facts
    [[ $k == privileged ]] && fs_scan_wait
    c=$(arule_content "$k")
    [[ -z $c ]] && return 0
    write_file "$(arule_file "$k")" "$MANAGED_HDR"$'\n'"$c" 0640
    flag auditd
}
fix_arule() { echo "Writes the rules to $F_AUDIT_RULES_DIR/50-cis-<key>.rules (unsupported syscalls are filtered for your CPU) and loads them with augenrules."; }
audit_x_audit_immutable() {
    have auditctl || { DETAIL="auditd not installed"; return 1; }
    grep -Eq '^\s*-e\s+2' <<<"$(cat_files "$F_AUDIT_RULES_DIR"/*.rules | tail -5)" || { DETAIL="-e 2 is not the last rule"; return 1; }
    timeout 10 auditctl -s 2>/dev/null | grep -q 'enabled 2' || { DETAIL="configured, locked after reboot"; return 4; }
    DETAIL="audit rules are immutable"
    return 0
}
apply_x_audit_immutable() {
    apt_install auditd || return 1
    write_file "$F_AUDIT_RULES_DIR/99-finalize.rules" "$MANAGED_HDR"$'\n'"-e 2" 0640
    flag auditd
}
FIX[audit_immutable]="Adds '-e 2' in 99-finalize.rules so rules cannot change until reboot."
audit_x_audit_sync() {
    have augenrules || { DETAIL="auditd not installed"; return 1; }
    local out
    out=$(timeout 20 augenrules --check 2>&1)
    [[ $out == *"No change"* ]] && { DETAIL="running rules match disk"; return 0; }
    DETAIL="rules on disk differ from running rules"
    return 1
}
apply_x_audit_sync() { flag auditd; }
FIX[audit_sync]="Reloads the on-disk rules with augenrules --load (a reboot is needed once rules are immutable)."

# ---- 6.3 AIDE -------------------------------------------------------------------
audit_x_aide_init() {
    pkg_installed aide || { DETAIL="aide not installed"; return 1; }
    [[ -s /var/lib/aide/aide.db || -s /var/lib/aide/aide.db.gz ]] || { DETAIL="installed, no baseline database"; return 1; }
    DETAIL="baseline $(date -r /var/lib/aide/aide.db* +%F 2>/dev/null | head -1)"
    return 0
}
apply_x_aide_init() {
    apt_install aide aide-common || return 1
    if [[ -s /var/lib/aide/aide.db ]]; then note "  = baseline already exists — not overwritten"; return 0; fi
    note "  ⏳ building the AIDE baseline (this can take several minutes)"
    undo_none # the database is harmless to keep
    do_cmd "build AIDE baseline" aideinit -y -f
}
FIX[aide_init]="Installs AIDE and builds the baseline database (never overwrites an existing one)."
audit_x_aide_cron() {
    pkg_installed aide || { DETAIL="aide not installed"; return 1; }
    systemctl is-enabled --quiet dailyaidecheck.timer 2>/dev/null && { DETAIL="dailyaidecheck.timer"; return 0; }
    [[ -x /etc/cron.daily/aide || -x /etc/cron.daily/dailyaidecheck ]] && { DETAIL="cron.daily"; return 0; }
    grep -Rqs 'aide' /etc/cron.d /etc/crontab && { DETAIL="cron"; return 0; }
    DETAIL="no scheduled check"
    return 1
}
apply_x_aide_cron() {
    apt_install aide aide-common || return 1
    if systemctl cat dailyaidecheck.timer >/dev/null 2>&1; then svc_enable_now dailyaidecheck.timer
    else write_file /etc/cron.d/cis-aide "$MANAGED_HDR"$'\n'"0 5 * * * root /usr/bin/aide --config /etc/aide/aide.conf --check" 0644; fi
}
FIX[aide_cron]="Enables dailyaidecheck.timer (or a daily cron job)."
AIDE_TOOLS="auditctl auditd ausearch aureport autrace augenrules"
audit_x_aide_tools() {
    pkg_installed aide || { DETAIL="aide not installed"; return 1; }
    local t miss=()
    for t in $AIDE_TOOLS; do grep -Eqs "^\s*(/usr)?/sbin/$t\s+.*sha512" /etc/aide/aide.conf /etc/aide/aide.conf.d/* || miss+=("$t"); done
    ((${#miss[@]})) && { DETAIL="not protected: ${miss[*]}"; return 1; }
    DETAIL="audit tools hashed with SHA-512"
    return 0
}
apply_x_aide_tools() {
    apt_install aide aide-common || return 1
    local t c="# $MANAGED_HDR"
    for t in $AIDE_TOOLS; do c+=$'\n'"/usr/sbin/$t p+i+n+u+g+s+b+acl+xattrs+sha512"; done
    write_file /etc/aide/aide.conf.d/99_aide_cis_audit_tools "$c" 0644
}
FIX[aide_tools]="Adds SHA-512 integrity rules for the audit tools to /etc/aide/aide.conf.d."

# ---- 7 system maintenance ----------------------------------------------------------
audit_x_ww() {
    fs_scan_wait
    local n=$((${#FS_WWF[@]} + ${#FS_WWD[@]}))
    ((n)) || { DETAIL="none found"; return 0; }
    DETAIL="${#FS_WWF[@]} world-writable file(s), ${#FS_WWD[@]} dir(s) without sticky bit"
    return 1
}
apply_x_ww() {
    local f
    for f in "${FS_WWF[@]}"; do set_mode "$f" "$(printf '%o' $((8#$(stat -c %a "$f") & ~8#002)))"; done
    for f in "${FS_WWD[@]}"; do backup_meta "$f"; undo_none; do_cmd "sticky bit on $f" chmod +t "$f"; done
}
FIX[ww]="Removes world-write from files and adds the sticky bit to world-writable directories."
audit_x_unowned() {
    fs_scan_wait
    ((${#FS_UNOWNED[@]})) || { DETAIL="none found"; return 0; }
    DETAIL="${#FS_UNOWNED[@]}: $(list_short "${FS_UNOWNED[@]}")"
    return 2
}
audit_x_suid() {
    fs_scan_wait
    DETAIL="${#FS_SUID[@]} SUID/SGID programs — review that each is expected"
    return 2
}
audit_x_shadowed() {
    local u
    u=$(awk -F: '$2!="x"{print $1}' /etc/passwd | paste -sd' ')
    [[ -z $u ]] && { DETAIL="all use /etc/shadow"; return 0; }
    DETAIL="not shadowed: $u"
    return 1
}
apply_x_shadowed() { do_cmd "move passwords to /etc/shadow" pwconv; }
FIX[shadowed]="Runs pwconv."
audit_x_empty_pw() {
    local u
    u=$(awk -F: '$2==""{print $1}' /etc/shadow | paste -sd' ')
    [[ -z $u ]] && { DETAIL="none"; return 0; }
    DETAIL="empty password: $u"
    return 1
}
apply_x_empty_pw() {
    local u
    for u in $(awk -F: '$2==""{print $1}' /etc/shadow); do do_cmd "lock $u" passwd -l "$u"; done
}
FIX[empty_pw]="Locks accounts whose password field is empty."
audit_x_groups_exist() {
    local g
    g=$(awk -F: 'NR==FNR{g[$3]=1; next} !($4 in g){print $1"("$4")"}' /etc/group /etc/passwd | paste -sd' ')
    [[ -z $g ]] && { DETAIL="consistent"; return 0; }
    DETAIL="missing groups for: $g"
    return 2
}
audit_x_shadow_grp() {
    local m p
    m=$(getent group shadow | cut -d: -f4)
    p=$(awk -F: -v g="$(getent group shadow | cut -d: -f3)" '$4==g{print $1}' /etc/passwd | paste -sd' ')
    [[ -z $m && -z $p ]] && { DETAIL="empty"; return 0; }
    DETAIL="members: ${m:-} ${p:-}"
    return 2
}
audit_x_dups() {
    local d=()
    [[ -n $(cut -d: -f3 /etc/passwd | sort | uniq -d) ]] && d+=("UIDs")
    [[ -n $(cut -d: -f3 /etc/group | sort | uniq -d) ]] && d+=("GIDs")
    [[ -n $(cut -d: -f1 /etc/passwd | sort | uniq -d) ]] && d+=("user names")
    [[ -n $(cut -d: -f1 /etc/group | sort | uniq -d) ]] && d+=("group names")
    ((${#d[@]})) && { DETAIL="duplicate ${d[*]}"; return 2; }
    DETAIL="no duplicates"
    return 0
}
audit_x_homes() {
    local u uid h bad=() m o
    while IFS=: read -r u uid h; do
        [[ $u == root ]] && continue
        [[ -d $h ]] || { bad+=("$u: no home"); continue; }
        read -r m o < <(stat -Lc '%a %U' "$h")
        [[ $o == "$u" ]] || bad+=("$u: owner $o")
        ((8#$m & 8#027)) && bad+=("$u: $m")
    done < <(interactive_users)
    ((${#bad[@]})) && { DETAIL="$(list_short "${bad[@]}")"; return 1; }
    DETAIL="homes exist, owned, 0750 or stricter"
    return 0
}
apply_x_homes() {
    local u uid h m
    while IFS=: read -r u uid h; do
        [[ $u == root || ! -d $h ]] && continue
        set_owner "$h" "$u:$(id -gn "$u")"
        m=$(stat -Lc %a "$h")
        ((8#$m & 8#027)) && set_mode "$h" "$(printf '%o' $((8#$m & ~8#027)))"
    done < <(interactive_users)
    return 0
}
FIX[homes]="Corrects owner and removes group-write and 'other' access on interactive users' home directories."
audit_x_dotfiles() {
    local u uid h f bad=() m
    while IFS=: read -r u uid h; do
        [[ -d $h ]] || continue
        for f in "$h"/.[!.]*; do
            [[ -f $f && ! -L $f ]] || continue
            m=$(stat -c %a "$f")
            case ${f##*/} in
                .forward | .rhosts) bad+=("${f}") ;;
                .netrc | .bash_history) ((8#$m & 8#177)) && bad+=("$f=$m") ;;
                *) ((8#$m & 8#022)) && bad+=("$f=$m") ;;
            esac
        done
    done < <(interactive_users)
    ((${#bad[@]})) && { DETAIL="$(list_short "${bad[@]}")"; return 1; }
    DETAIL="dot files secured"
    return 0
}
apply_x_dotfiles() {
    local u uid h f m
    while IFS=: read -r u uid h; do
        [[ -d $h ]] || continue
        for f in "$h"/.[!.]*; do
            [[ -f $f && ! -L $f ]] || continue
            m=$(stat -c %a "$f")
            case ${f##*/} in
                .forward | .rhosts) note "  ⚠ review and remove $f manually" ;;
                .netrc | .bash_history) ((8#$m & 8#177)) && set_mode "$f" "$(printf '%o' $((8#$m & 8#600)))" ;;
                *) ((8#$m & 8#022)) && set_mode "$f" "$(printf '%o' $((8#$m & ~8#022)))" ;;
            esac
        done
    done < <(interactive_users)
    return 0
}
FIX[dotfiles]="Tightens dot-file permissions (.netrc/.bash_history 0600, others not group/world-writable). .forward/.rhosts are reported, not deleted."

# ---- Extras (beyond CIS) -------------------------------------------------------------
audit_x_v1_leftovers() {
    local bad=()
    grep -Eqs '^\s*(blacklist|install)\s+(vfat|squashfs)\b' /etc/modprobe.d/cis_hardening.conf && bad+=("vfat/squashfs blocked (breaks UEFI boot / snaps)")
    grep -Eqs '^\s*GRUB_CMDLINE_LINUX=.*\bnousb\b' /etc/default/grub && bad+=("'nousb' on kernel cmdline (kills USB keyboards)")
    grep -Eqs '^\s*proc\s.*hidepid' /etc/fstab && bad+=("hidepid on /proc (can break logind)")
    [[ -d /etc/sudoers.d && $(stat -c %a /etc/sudoers.d) == 440 ]] && bad+=("/etc/sudoers.d mode 440 (not traversable)")
    ((${#bad[@]})) && { DETAIL="${bad[*]}"; return 1; }
    DETAIL="no risky v1.0 settings found"
    return 0
}
apply_x_v1_leftovers() {
    local f=/etc/modprobe.d/cis_hardening.conf
    if [[ -f $f ]]; then kv_remove "$f" 'blacklist[[:space:]]+vfat'; kv_remove "$f" 'install[[:space:]]+vfat'; kv_remove "$f" 'blacklist[[:space:]]+squashfs'; kv_remove "$f" 'install[[:space:]]+squashfs'; flag initramfs; fi
    if grep -Eqs '^\s*GRUB_CMDLINE_LINUX=.*\bnousb\b' /etc/default/grub; then
        write_file /etc/default/grub "$(sed -E '/^\s*GRUB_CMDLINE_LINUX=/ s/ ?\bnousb\b//' /etc/default/grub)"
        flag grub
    fi
    grep -Eqs '^\s*proc\s.*hidepid' /etc/fstab && write_file /etc/fstab "$(sed -E 's/^(\s*proc\s.*hidepid.*)$/# \1    # disabled by cis-hardening v2/' /etc/fstab)"
    [[ -d /etc/sudoers.d && $(stat -c %a /etc/sudoers.d) == 440 ]] && set_mode /etc/sudoers.d 0750
    return 0
}
FIX[v1_leftovers]="Undoes v1.0 settings that can break systems: vfat/squashfs blacklist, nousb, hidepid on /proc, a 440 /etc/sudoers.d."
audit_x_fail2ban() {
    pkg_installed fail2ban || { DETAIL="not installed"; return 1; }
    systemctl is-active --quiet fail2ban || { DETAIL="installed, not running"; return 1; }
    timeout 10 fail2ban-client status sshd >/dev/null 2>&1 || { DETAIL="sshd jail not active"; return 1; }
    DETAIL="sshd jail active"
    return 0
}
apply_x_fail2ban() {
    apt_install fail2ban python3-systemd || return 1
    local ports
    ports=$(ssh_ports_all)
    write_file /etc/fail2ban/jail.d/60-cis-hardening.local "$MANAGED_HDR
[DEFAULT]
bantime   = 1h
findtime  = 10m
maxretry  = 5
destemail = $ADMIN_EMAIL

[sshd]
enabled = true
port    = ${ports// /,}
backend = systemd" 0640
    svc_enable_now fail2ban && { undo_none; do_cmd "reload fail2ban" fail2ban-client reload; }
}
FIX[fail2ban]="Installs Fail2Ban with an sshd jail (systemd journal backend, 5 tries → 1 h ban)."
audit_x_clamav() {
    pkg_installed clamav || { DETAIL="not installed"; return 1; }
    systemctl is-active --quiet clamav-freshclam || { DETAIL="signature updates not running"; return 1; }
    DETAIL="installed, freshclam running"
    return 0
}
apply_x_clamav() { apt_install clamav clamav-freshclam && svc_enable_now clamav-freshclam; }
FIX[clamav]="Installs ClamAV and keeps signatures updated with clamav-freshclam."
audit_x_chkrootkit() {
    pkg_installed chkrootkit || { DETAIL="not installed"; return 1; }
    systemctl is-enabled --quiet chkrootkit.timer 2>/dev/null && { DETAIL="daily timer"; return 0; }
    grep -qs '^RUN_DAILY="true"' /etc/chkrootkit/chkrootkit.conf && { DETAIL="daily via cron"; return 0; }
    DETAIL="installed, not scheduled"
    return 1
}
apply_x_chkrootkit() {
    apt_install chkrootkit || return 1
    if systemctl cat chkrootkit.timer >/dev/null 2>&1; then svc_enable_now chkrootkit.timer
    elif [[ -f /etc/chkrootkit/chkrootkit.conf ]] || ((DRY_RUN)); then
        kv_edit /etc/chkrootkit/chkrootkit.conf RUN_DAILY 'RUN_DAILY="true"'
        kv_edit /etc/chkrootkit/chkrootkit.conf MAILTO "MAILTO=\"$ADMIN_EMAIL\""
    fi
}
FIX[chkrootkit]="Installs chkrootkit and schedules a daily scan."
audit_x_debsums() {
    pkg_installed debsums || { DETAIL="debsums not installed"; return 1; }
    local interval
    interval=$(awk -F= '/^[[:space:]]*CRON_CHECK=/ {v=$2; sub(/[[:space:]]*#.*/, "", v); gsub(/["\047[:space:]]/, "", v)} END {print v}' /etc/default/debsums 2>/dev/null)
    if [[ $interval == @(daily|weekly|monthly) && -x /etc/cron.$interval/debsums ]]; then
        DETAIL="$interval via cron"; return 0
    fi
    DETAIL="package checks are not scheduled"; return 1
}
apply_x_debsums() {
    apt_install debsums || return 1
    audit_x_debsums && return 0
    kv_edit /etc/default/debsums CRON_CHECK 'CRON_CHECK="weekly"'
}
FIX[debsums]="Installs debsums and enables weekly checks, preserving an existing active schedule."

audit_x_autoupd() {
    pkg_installed unattended-upgrades || { DETAIL="not installed"; return 1; }
    if apt-config dump | awk '
        { key=tolower($1); value=$2; gsub(/[";]/, "", value)
          if (key=="apt::periodic::enable") enabled=value
          if (key=="apt::periodic::update-package-lists") refresh=value
          if (key=="apt::periodic::unattended-upgrade") upgrade=value }
        END {exit !((enabled=="" || enabled=="1") && (refresh=="1" || refresh=="always") && (upgrade=="1" || upgrade=="always"))}'; then
        DETAIL="daily package refresh and unattended upgrades configured"; return 0
    fi
    DETAIL="APT periodic refresh or unattended upgrades disabled or not daily"
    return 1
}
apply_x_autoupd() {
    apt_install unattended-upgrades || return 1
    write_file /etc/apt/apt.conf.d/99-zz-cis-periodic 'APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";' 0644
}
FIX[autoupd]="Installs unattended-upgrades and enables daily security updates."
# What users see at SSH login until they have set up 2FA (POSIX sh: it is sourced by every login shell).
TWOFA_PROFILE='# Managed by Aureum CIS Hardening v2 — https://github.com/vjkolaventy/cis_hardening
# Offers two-factor (2FA) setup at every SSH login until the user has done it.
# It can be skipped; it only runs for interactive SSH logins.
_cis_2fa_setup() {
    case $- in *i*) ;; *) return 0 ;; esac
    [ -n "${SSH_CONNECTION:-}" ] || return 0
    [ -t 0 ] && [ -t 1 ] || return 0
    [ -e "$HOME/.google_authenticator" ] && return 0
    command -v google-authenticator >/dev/null 2>&1 || return 0
    grep -qs "^[[:space:]]*auth.*pam_google_authenticator" /etc/pam.d/sshd || return 0
    printf "\n  \033[1;33mTwo-factor authentication (2FA) is not set up for your account.\033[0m\n"
    printf "  It adds a 6-digit code from an authenticator app on your phone\n"
    printf "  (Google Authenticator, Aegis, Authy, 1Password ...) to your SSH password login.\n\n"
    printf "  Set it up now? [Y/n] "
    _cis_2fa_ans=""
    trap "_cis_2fa_ans=n" INT
    read -r _cis_2fa_ans || _cis_2fa_ans=${_cis_2fa_ans:-n}
    case $_cis_2fa_ans in
        [Nn]*) ;;
        *)
            printf "\n  Scan the QR code with your app, then type the code it shows to confirm.\n"
            printf "  Write down the emergency codes: each one works once if you lose your phone.\n\n"
            google-authenticator -t -d -f -r 3 -R 30 -w 3
            ;;
    esac
    trap - INT
    if [ -e "$HOME/.google_authenticator" ]; then
        printf "\n  \033[1;32m2FA is on.\033[0m From now on your SSH password login asks for a verification code.\n\n"
    else
        printf "\n  2FA was not set up. You will be asked again at your next login.\n"
        printf "  To do it any time, run:  google-authenticator -t -d -f -r 3 -R 30 -w 3\n\n"
    fi
}
_cis_2fa_setup
unset -f _cis_2fa_setup
unset _cis_2fa_ans'
audit_x_totp() {
    [[ $SSHD_STATE == ok ]] || { DETAIL="sshd not available"; return 3; }
    pkg_installed libpam-google-authenticator || { DETAIL="not installed"; return 1; }
    grep -Eqs '^\s*auth\s+.*pam_google_authenticator\.so' /etc/pam.d/sshd || { DETAIL="not in /etc/pam.d/sshd"; return 1; }
    [[ ${SSHD[usepam]:-no} == yes ]] || { DETAIL="UsePAM is off"; return 1; }
    [[ ${SSHD[kbdinteractiveauthentication]:-no} == yes ]] || { DETAIL="KbdInteractiveAuthentication is off, so no code is asked"; return 1; }
    [[ -f $F_PROFILE_2FA ]] || { DETAIL="installed, but users are not asked to set it up at login"; return 1; }
    local u uid h all=0 done_n=0
    while IFS=: read -r u uid h; do
        ((all++))
        [[ -e $h/.google_authenticator ]] && ((done_n++))
    done < <(interactive_users)
    DETAIL="on · $done_n of $all login accounts have set it up; the others are asked at each SSH login"
    return 0
}
apply_x_totp() {
    local pam=/etc/pam.d/sshd cur new i
    [[ $SSHD_STATE == absent ]] && { note "  ✘ openssh-server is not installed"; return 1; }
    # Password + code makes no sense when SSH passwords are off, and turning on
    # keyboard-interactive logins would quietly bring password logins back.
    if [[ ${SSHD[passwordauthentication]:-yes} == no ]]; then
        note "  ✘ SSH is key-only (password logins are off), so password + code 2FA does not apply here"
        return 1
    fi
    for ((i = 0; i < NCTL; i++)); do
        if [[ ${C_ARGS[i]} == ssh_nopass && ${C_SEL[i]} == 1 ]]; then
            note "  ✘ 'SSH key-only logins' (${C_ID[i]}) is selected too: choose one — 2FA here is for password logins"
            return 1
        fi
    done
    [[ -f $pam ]] || { note "  ✘ $pam not found"; return 1; }
    apt_install libpam-google-authenticator || return 1
    cur=$(<"$(planned_src "$pam")")
    if ! grep -Eq 'pam_google_authenticator\.so' <<<"$cur"; then
        new=$(awk '{print} /^@include[[:space:]]+common-auth/ && !d {print "auth required pam_google_authenticator.so nullok   # cis-hardening: 2FA code after the password"; d=1}' <<<"$cur")
        grep -q 'pam_google_authenticator' <<<"$new" ||
            new="auth required pam_google_authenticator.so nullok   # cis-hardening: 2FA code"$'\n'"$cur"
        write_file "$pam" "$new" || return 1
    fi
    apply_sshd "usepam|eq|yes|UsePAM yes;kbdinteractiveauthentication|eq|yes|KbdInteractiveAuthentication yes" || return 1
    write_file "$F_PROFILE_2FA" "$TWOFA_PROFILE" 0644
}
FIX[totp]="Installs libpam-google-authenticator, adds it to /etc/pam.d/sshd after the password step ('nullok', so people who have not set it up can still log in), turns on keyboard-interactive SSH, and installs $F_PROFILE_2FA, which offers the setup at each SSH login until it is done."
audit_x_ssh_nopass() {
    [[ $SSHD_STATE == ok ]] || { DETAIL="sshd not available"; return 3; }
    if [[ ${SSHD[passwordauthentication]:-} == no ]]; then
        [[ ${SSHD[kbdinteractiveauthentication]:-no} == no ]] && { DETAIL="key-only logins"; return 0; }
        DETAIL="passwords still accepted through keyboard-interactive logins"
        return 1
    fi
    DETAIL="password logins allowed"
    return 1
}
apply_x_ssh_nopass() {
    local h
    h=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
    if [[ -z $ADMIN_USER || ! -s $h/.ssh/authorized_keys ]]; then
        note "  ✘ refusing: ${ADMIN_USER:-the admin account} has no ~/.ssh/authorized_keys — you would be locked out"
        return 1
    fi
    apply_sshd "passwordauthentication|eq|no|PasswordAuthentication no;kbdinteractiveauthentication|eq|no|KbdInteractiveAuthentication no"
}
FIX[ssh_nopass]="Sets PasswordAuthentication no and KbdInteractiveAuthentication no — only after confirming your admin account has an authorized SSH key. This also switches off password + code 2FA."
audit_x_lock_root() {
    [[ $(passwd -S root 2>/dev/null | awk '{print $2}') == L ]] && { DETAIL="locked"; return 0; }
    DETAIL="root password usable"
    return 1
}
apply_x_lock_root() {
    if [[ -z $ADMIN_USER ]] || ! id -nG "$ADMIN_USER" | grep -Eqw 'sudo|wheel|admin'; then
        note "  ✘ refusing: no non-root admin with sudo rights detected"
        return 1
    fi
    undo_with "passwd -u root" # root had a usable password before, so unlocking restores exactly that
    do_cmd "lock root password" passwd -l root
}
FIX[lock_root]="Locks root's password after confirming you have a sudo-capable admin account."
audit_x_ipv6_off() { audit_sysctl "net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 net.ipv6.conf.lo.disable_ipv6=1" && { DETAIL="IPv6 disabled"; return 0; }; return 1; }
apply_x_ipv6_off() {
    apply_sysctl "net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 net.ipv6.conf.lo.disable_ipv6=1"
    [[ -f /etc/default/ufw ]] && kv_edit /etc/default/ufw IPV6 "IPV6=no"
    return 0
}
FIX[ipv6_off]="Disables IPv6 via sysctl and tells UFW not to manage IPv6 rules."

# =================================================================================
#  Disk space, log retention and remote logging (extras shown in section 6)
# =================================================================================
F_LOGROTATE=/etc/logrotate.d/cis-hardening
F_RSYSLOG_REMOTE=/etc/rsyslog.d/60-cis-remote.conf
F_APT_CLEAN=/etc/apt/apt.conf.d/60cis-hardening-autoclean
JOURNALD_FILES="/usr/lib/systemd/journald.conf.d/*.conf /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf"

# ---- disk space ------------------------------------------------------------------
declare -A DF_TARGET=() DF_SIZE=() DF_AVAIL=() DF_PCENT=() DF_IPCENT=()
DISK_PATHS=(/ /var /var/log /var/log/audit /var/tmp /tmp /boot)
# What this tool's logging, auditing and scanning features need, in MB: "minimum recommended".
# Guidance only — these are not CIS values.
declare -A DISK_NEED=([/]="4096 8192" [/var]="2048 8192" [/var/log]="1024 4096" [/var/log/audit]="1024 4096"
    [/var/tmp]="512 1024" [/tmp]="512 1024" [/boot]="256 512")

load_disk_facts() {
    DF_TARGET=() DF_SIZE=() DF_AVAIL=() DF_PCENT=() DF_IPCENT=()
    local p t s a pc ipc
    for p in "${DISK_PATHS[@]}"; do
        [[ -d $p ]] || continue
        read -r t s a pc ipc < <(df -B1M --output=target,size,avail,pcent,ipcent "$p" 2>/dev/null | tail -n 1)
        [[ $s =~ ^[0-9]+$ && $a =~ ^[0-9]+$ ]] || continue
        pc=${pc%\%} ipc=${ipc%\%}
        [[ $pc =~ ^[0-9]+$ ]] || pc=0
        [[ $ipc =~ ^[0-9]+$ ]] || ipc=0 # some filesystems have no inode limit
        DF_TARGET[$p]=$t DF_SIZE[$p]=$s DF_AVAIL[$p]=$a DF_PCENT[$p]=$pc DF_IPCENT[$p]=$ipc
    done
}
mb_h() { # MB → MBH, e.g. 480M or 3.9G
    local m=$1
    if ((m >= 1024)); then MBH="$((m / 1024)).$(((m % 1024) * 10 / 1024))G"; else MBH="${m}M"; fi
    MBH=${MBH/.0G/G}
}
join_dot() { # items... → JD, joined with " · "
    local IFS=$'\x1f'
    JD="$*"
    JD=${JD//$'\x1f'/ · }
}
clamp() { # value min max → CL
    CL=$1
    ((CL < $2)) && CL=$2
    ((CL > $3)) && CL=$3
    return 0
}
disk_target() { # path → DT (the filesystem it lives on; an audit log dir that does not exist yet follows /var/log)
    DT=${DF_TARGET[$1]:-}
    [[ -z $DT && $1 == /var/log/audit ]] && ((PROFILE_LVL == 2)) && DT=${DF_TARGET[/var/log]:-}
    return 0
}
audit_disk() {
    local p=$1 t q n1 n2 min=0 rec=0 s a pc ipc holds=() bad=() warn=() tail=""
    t=${DF_TARGET[$p]:-}
    if [[ -z $t ]]; then
        DETAIL="$p does not exist"
        [[ $p == /var/log/audit ]] && DETAIL="auditd is not installed, so there is no audit log directory yet"
        return 3
    fi
    if [[ $t != "$p" ]]; then DETAIL="not a separate partition — its space is counted under $t"; return 3; fi
    # a filesystem must have room for everything that lives on it
    for q in "${DISK_PATHS[@]}"; do
        disk_target "$q"
        [[ $DT == "$t" ]] || continue
        read -r n1 n2 <<<"${DISK_NEED[$q]}"
        min=$((min + n1)) rec=$((rec + n2))
        [[ $q != "$p" ]] && holds+=("$q")
    done
    s=${DF_SIZE[$p]} a=${DF_AVAIL[$p]} pc=${DF_PCENT[$p]} ipc=${DF_IPCENT[$p]}
    mb_h "$s"; local hs=$MBH
    mb_h "$a"; local ha=$MBH
    if ((s < min)); then mb_h "$min"; bad+=("too small: $hs, needs at least $MBH")
    elif ((s < rec)); then mb_h "$rec"; warn+=("on the small side: $hs, $MBH recommended"); fi
    if ((pc >= 95)); then bad+=("$pc% full, only $ha free")
    elif ((pc >= 85)); then warn+=("$pc% full, $ha free"); fi
    if ((ipc >= 95)); then bad+=("$ipc% of inodes used")
    elif ((ipc >= 85)); then warn+=("$ipc% of inodes used"); fi
    ((${#holds[@]})) && tail=" (also holds ${holds[*]})"
    disk_target /var/log/audit
    if [[ $DT == "$t" ]] && ((${#bad[@]} + ${#warn[@]})) && grep -Eqsi '^\s*max_log_file_action\s*=\s*keep_logs' /etc/audit/auditd.conf; then
        tail+=" — auditd keeps every audit log, and stops the system when this fills up"
    fi
    if ((${#bad[@]})); then
        join_dot "${bad[@]}" "${warn[@]}"
        DETAIL="$JD$tail"
        return 1
    fi
    if ((${#warn[@]})); then
        join_dot "${warn[@]}"
        DETAIL="$JD$tail"
        return 2
    fi
    DETAIL="$hs, $pc% used, $ha free$tail"
    return 0
}
fix_disk() { echo "Review only. Grow the partition or volume, or keep fewer logs: set shorter retention in Settings → Log rotation and apply 6.4.8. The sizes are what this tool's logging, auditing and scanning features need; they are guidance, not CIS values."; }

# Space the selected controls will need, compared with what is free → SPACE_WARN[]
space_preflight() {
    SPACE_WARN=()
    local i need=0 what=() any=0
    for ((i = 0; i < NCTL; i++)); do
        ((C_SEL[i])) || continue
        any=1
        case ${C_KIND[i]}:${C_ARGS[i]} in
            fn:clamav) need=$((need + 1024)); what+=("ClamAV signatures") ;;
            fn:aide_init) need=$((need + 512)); what+=("AIDE database") ;;
            arule:* | pkg_present:auditd*) ((need < 256)) && need=256 ;;
        esac
    done
    ((any)) && need=$((need + 200)) # packages and their caches
    if ((any)) && [[ -n ${DF_AVAIL[/var]:-} ]] && ((${DF_AVAIL[/var]} < need)); then
        mb_h "$need"; local hn=$MBH
        mb_h "${DF_AVAIL[/var]}"
        local w=""
        ((${#what[@]})) && { w=$(IFS=,; echo "${what[*]}"); w=" (${w//,/, })"; }
        SPACE_WARN+=("/var has $MBH free; this selection needs about $hn$w")
    fi
    for ((i = 0; i < NCTL; i++)); do
        [[ ${C_KIND[i]} == disk && ${C_STATUS[i]} == fail ]] && SPACE_WARN+=("${C_ARGS[i]}: ${C_DETAIL[i]}")
    done
    return 0
}

# ---- log retention ----------------------------------------------------------------
LP_JOURNAL_MB=0 LP_KEEPFREE_MB=0 LP_JFILE_MB=0 LP_DAYS=0 LP_FREQ=weekly LP_KEEP=0 LP_MAXSIZE_MB=0
LP_AUDIT_MB=0 LP_AUDIT_FILE_MB=0 LP_AUDIT_NUM=0 LP_FS_MB=0
log_plan() { # effective retention values → LP_*  (automatic values are sized to the disk)
    local fs=${DF_SIZE[/var/log]:-${DF_SIZE[/]:-10240}} tier=0 afs budget
    LP_FS_MB=$fs
    ((fs >= 2048)) && tier=1
    ((fs >= 8192)) && tier=2
    local days=(30 60 90) keep=(4 8 12)
    clamp $((fs / 10)) 64 2048; LP_JOURNAL_MB=$CL
    LP_DAYS=${days[tier]} LP_FREQ=weekly LP_KEEP=${keep[tier]}
    if [[ ${DF_TARGET[/var/log/audit]:-} == /var/log/audit ]]; then
        budget=$((${DF_SIZE[/var/log/audit]} / 2)) # its own partition: use half of it
    else
        clamp $((fs / 20)) 64 2048; budget=$CL
    fi
    if [[ $LOG_MODE == manual ]]; then
        [[ -n $LOG_JOURNAL_MB ]] && LP_JOURNAL_MB=$LOG_JOURNAL_MB
        [[ -n $LOG_DAYS ]] && LP_DAYS=$LOG_DAYS
        [[ -n $LOG_FREQ ]] && LP_FREQ=$LOG_FREQ
        [[ -n $LOG_KEEP ]] && LP_KEEP=$LOG_KEEP
        [[ -n $AUDIT_LOG_MB ]] && budget=$AUDIT_LOG_MB
    fi
    clamp $((fs * 15 / 100)) 64 2048; LP_KEEPFREE_MB=$CL
    clamp $((LP_JOURNAL_MB / 8)) 8 128; LP_JFILE_MB=$CL
    clamp $((fs / 100)) 10 100; LP_MAXSIZE_MB=$CL
    LP_AUDIT_MB=$budget
    clamp $((budget / 8)) 8 64; LP_AUDIT_FILE_MB=$CL
    clamp $((budget / LP_AUDIT_FILE_MB)) 2 99; LP_AUDIT_NUM=$CL
}
log_plan_summary() { # → LPS (one line)
    log_plan
    mb_h "$LP_JOURNAL_MB"
    LPS="journal $MBH / $LP_DAYS days · log files $LP_FREQ ×$LP_KEEP"
    LPS_SHORT=$LPS
    if [[ $AUDIT_LOG_POLICY == rotate ]]; then mb_h "$LP_AUDIT_MB"; LPS+=" · audit logs $MBH cap"; else LPS+=" · audit logs all kept"; fi
}
journald_wanted() { # → lines "Key=value"
    printf '%s\n' "SystemMaxUse=${LP_JOURNAL_MB}M" "SystemKeepFree=${LP_KEEPFREE_MB}M" "SystemMaxFileSize=${LP_JFILE_MB}M" \
        "MaxRetentionSec=${LP_DAYS}day" "MaxFileSec=1week"
}
logrotate_dropin() {
    cat <<EOF
$MANAGED_HDR
# The sudo log (CIS 5.2.3) has no rotation of its own.
/var/log/sudo.log {
    $LP_FREQ
    rotate $LP_KEEP
    maxsize ${LP_MAXSIZE_MB}M
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
}
EOF
}
logrotate_global_now() { # → LR_FREQ LR_ROTATE LR_COMPRESS LR_MAXSIZE (global options of /etc/logrotate.conf)
    LR_FREQ="" LR_ROTATE="" LR_COMPRESS=no LR_MAXSIZE=""
    [[ -r /etc/logrotate.conf ]] || return 1
    read -r LR_FREQ LR_ROTATE LR_COMPRESS LR_MAXSIZE < <(awk '
        { line = $0; sub(/#.*/, "", line)
          if (depth == 0) {
              if (line ~ /^[[:space:]]*(daily|weekly|monthly|yearly)[[:space:]]*$/) { gsub(/[[:space:]]/, "", line); f = line }
              else if (line ~ /^[[:space:]]*rotate[[:space:]]+[0-9]+/) { split(line, a, " "); r = a[2] }
              else if (line ~ /^[[:space:]]*compress[[:space:]]*$/) c = "yes"
              else if (line ~ /^[[:space:]]*maxsize[[:space:]]/) { split(line, a, " "); m = a[2] }
          }
          n = gsub(/\{/, "{", line); k = gsub(/\}/, "}", line); depth += n - k; if (depth < 0) depth = 0 }
        END { print (f == "" ? "-" : f), (r == "" ? "-" : r), (c == "" ? "no" : c), (m == "" ? "-" : m) }' /etc/logrotate.conf)
}
logrotate_global_edit() { # current-text → new text with our global options set before the first include/log entry
    awk -v f="$LP_FREQ" -v r="$LP_KEEP" -v m="$LP_MAXSIZE_MB" '
        function missing() {
            if (!df) { print f; df = 1 }
            if (!dr) { print "rotate " r; dr = 1 }
            if (!dc) { print "compress"; dc = 1 }
            if (!dd) { print "delaycompress"; dd = 1 }
            if (!dm) { print "maxsize " m "M"; dm = 1 }
            ins = 1
        }
        { line = $0
          if (depth == 0 && !ins) {
              if (line ~ /^[[:space:]]*(daily|weekly|monthly|yearly)[[:space:]]*$/) { if (!df) { print f; df = 1 }; next }
              if (line ~ /^[[:space:]]*rotate[[:space:]]+[0-9]+/) { if (!dr) { print "rotate " r; dr = 1 }; next }
              if (line ~ /^[[:space:]]*#?[[:space:]]*compress[[:space:]]*$/) { if (!dc) { print "compress"; dc = 1 }; next }
              if (line ~ /^[[:space:]]*#?[[:space:]]*delaycompress[[:space:]]*$/) { if (!dd) { print "delaycompress"; dd = 1 }; next }
              if (line ~ /^[[:space:]]*maxsize[[:space:]]/) { if (!dm) { print "maxsize " m "M"; dm = 1 }; next }
              if (line ~ /^[[:space:]]*include[[:space:]]/ || line ~ /^[[:space:]]*["\/]/ || line ~ /\{/) missing()
          }
          t = line; sub(/#.*/, "", t)
          n = gsub(/\{/, "{", t); k = gsub(/\}/, "}", t); depth += n - k; if (depth < 0) depth = 0
          print line }
        END { if (!ins) missing() }' <<<"$1"
}
logrotate_block_edit() { # text of a logrotate.d file → same file with our frequency, count and size cap
    local hasmax=0
    grep -Eq '^[[:space:]]*maxsize[[:space:]]' <<<"$1" && hasmax=1
    awk -v f="$LP_FREQ" -v r="$LP_KEEP" -v m="$LP_MAXSIZE_MB" -v hasmax="$hasmax" '
        /^[[:space:]]*(daily|weekly|monthly|yearly)[[:space:]]*$/ { match($0, /^[[:space:]]*/); print substr($0, 1, RLENGTH) f; next }
        /^[[:space:]]*rotate[[:space:]]+[0-9]+/ { match($0, /^[[:space:]]*/); ind = substr($0, 1, RLENGTH); print ind "rotate " r
            if (!hasmax) print ind "maxsize " m "M"; next }
        /^[[:space:]]*maxsize[[:space:]]/ { match($0, /^[[:space:]]*/); print substr($0, 1, RLENGTH) "maxsize " m "M"; next }
        { print }' <<<"$1"
}
audit_x_log_tuned() {
    log_plan
    local bad=() k v line
    # journald
    while IFS= read -r line; do
        k=${line%%=*} v=${line#*=}
        # shellcheck disable=SC2086
        kv_effective "$k" $JOURNALD_FILES
        if [[ $KV_VAL != "$v" ]]; then
            case $k in
                SystemMaxUse) if ((KV_SET)); then bad+=("journal limit $KV_VAL, wanted $v"); else bad+=("journal has no size limit"); fi ;;
                MaxRetentionSec) if ((KV_SET)); then bad+=("journal kept $KV_VAL, wanted $v"); else bad+=("journal has no age limit"); fi ;;
            esac
        fi
    done < <(journald_wanted)
    # logrotate
    if ! pkg_installed logrotate; then
        bad+=("logrotate not installed")
    else
        logrotate_global_now
        if [[ $LR_FREQ != "$LP_FREQ" || $LR_ROTATE != "$LP_KEEP" || $LR_COMPRESS != yes || $LR_MAXSIZE != "${LP_MAXSIZE_MB}M" ]]; then
            local cz="uncompressed"
            [[ $LR_COMPRESS == yes ]] && cz="compressed"
            bad+=("log files rotate ${LR_FREQ/-/?} ×${LR_ROTATE/-/?}, $cz; wanted $LP_FREQ ×$LP_KEEP, compressed, ${LP_MAXSIZE_MB}M cap")
        fi
        if [[ ! -f $F_LOGROTATE ]]; then bad+=("sudo log is never rotated")
        elif [[ $(<"$F_LOGROTATE") != "$(logrotate_dropin)" ]]; then bad+=("sudo log uses a different schedule"); fi
        if [[ -f /etc/logrotate.d/rsyslog ]]; then
            line=$(<"/etc/logrotate.d/rsyslog")
            [[ $(logrotate_block_edit "$line") == "$line" ]] || bad+=("syslog files use their own schedule")
        fi
    fi
    # auditd
    if [[ -f /etc/audit/auditd.conf ]]; then
        kv_effective space_left /etc/audit/auditd.conf
        [[ $KV_VAL == "25%" ]] || bad+=("audit low-space warning at ${KV_VAL:-default}, wanted 25%")
        if [[ $AUDIT_LOG_POLICY == rotate ]]; then
            kv_effective max_log_file_action /etc/audit/auditd.conf; local act=${KV_VAL,,}
            kv_effective num_logs /etc/audit/auditd.conf; local num=$KV_VAL
            kv_effective max_log_file /etc/audit/auditd.conf
            [[ $act == rotate && $num == "$LP_AUDIT_NUM" && $KV_VAL == "$LP_AUDIT_FILE_MB" ]] ||
                bad+=("audit logs: $act, ${num:-?} files of ${KV_VAL:-?}M; wanted rotate, $LP_AUDIT_NUM × ${LP_AUDIT_FILE_MB}M")
        fi
    fi
    [[ -f $F_APT_CLEAN ]] || bad+=("old package files are never cleaned up")
    if ((${#bad[@]})); then
        join_dot "${bad[@]}"
        DETAIL=$JD
        return 1
    fi
    log_plan_summary
    DETAIL="$LPS ($LOG_MODE)"
    return 0
}
apply_x_log_tuned() {
    log_plan
    local cur jl=() al=()
    apt_install logrotate || return 1
    mapfile -t jl < <(journald_wanted)
    kv_edit_many "$F_JOURNALD" "$MANAGED_HDR"$'\n'"[Journal]" "${jl[@]}" || return 1
    flag journald
    if [[ -f $(planned_src /etc/logrotate.conf) ]]; then
        cur=$(<"$(planned_src /etc/logrotate.conf)")
        write_file /etc/logrotate.conf "$(logrotate_global_edit "$cur")" || return 1
    fi
    if [[ -f /etc/logrotate.d/rsyslog ]]; then
        cur=$(<"$(planned_src /etc/logrotate.d/rsyslog)")
        write_file /etc/logrotate.d/rsyslog "$(logrotate_block_edit "$cur")" || return 1
    fi
    write_file "$F_LOGROTATE" "$(logrotate_dropin)" 0644 || return 1
    if ((!DRY_RUN)) && have logrotate && ! logrotate -d /etc/logrotate.conf >/dev/null 2>&1; then
        note "  ✘ logrotate rejected the new settings — rolled back"
        restore_from_run /etc/logrotate.conf
        restore_from_run /etc/logrotate.d/rsyslog
        restore_from_run "$F_LOGROTATE"
        return 1
    fi
    if [[ -f /etc/audit/auditd.conf ]] || pkg_installed auditd; then
        al=("space_left = 25%" "admin_space_left = 10%")
        [[ $AUDIT_LOG_POLICY == rotate ]] && al+=("max_log_file_action = rotate" "num_logs = $LP_AUDIT_NUM" "max_log_file = $LP_AUDIT_FILE_MB")
        kv_edit_many /etc/audit/auditd.conf "" "${al[@]}" || return 1
        [[ $AUDIT_LOG_POLICY == rotate ]] && note "  ℹ audit logs will rotate; CIS 6.2.2.1 asks to keep them all, so that control will show as failing"
        flag auditd
    fi
    write_file "$F_APT_CLEAN" "// $MANAGED_HDR
// Delete downloaded package files that can no longer be installed, once a week.
APT::Periodic::AutocleanInterval \"7\";" 0644
}
FIX[log_tuned]="Caps the systemd journal by size and age, sets logrotate's schedule, count, compression and size cap (global options, the syslog files and the sudo log), makes auditd warn at 25% free space, and cleans old package files weekly. Values come from Settings → Log rotation: automatic sizes them to your disk, manual uses yours."

# ---- remote logging ------------------------------------------------------------------
remote_target() { echo "$REMOTE_LOG_HOST:$REMOTE_LOG_PORT ($REMOTE_LOG_PROTO)"; }
remote_conf() {
    local proto=$REMOTE_LOG_PROTO extra="" host=${REMOTE_LOG_HOST#[} queue
    host=${host%]}
    queue='
    action.resumeRetryCount="-1"
    queue.type="LinkedList" queue.filename="cis_remote" queue.maxDiskSpace="256m" queue.saveOnShutdown="on"'
    case $REMOTE_LOG_PROTO in
        udp) queue="" ;;
        tls)
            proto=tcp
            extra='
    StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="'$host'" StreamDriver.CAFile="/etc/ssl/certs/ca-certificates.crt"'
            ;;
    esac
    cat <<EOF
$MANAGED_HDR
# Send a copy of every log message to the remote log server ($REMOTE_LOG_PROTO).
# If the server cannot be reached, up to 256 MB is queued on disk and sent later.
*.* action(type="omfwd" target="$host" port="$REMOTE_LOG_PORT" protocol="$proto"$queue$extra)
EOF
}
audit_x_remote_log() {
    if [[ $REMOTE_LOG != on ]]; then
        if [[ -f $F_RSYSLOG_REMOTE ]]; then
            DETAIL="still sending logs to $(grep -oE 'target="[^"]+" port="[^"]+"' "$F_RSYSLOG_REMOTE" | tr -d '"' | sed 's/target=//; s/ port=/:/') — apply to switch it off"
            return 1
        fi
        DETAIL="off — switch it on in Settings → Remote logging"
        return 3
    fi
    pkg_installed rsyslog || { DETAIL="rsyslog is not installed"; return 1; }
    [[ $REMOTE_LOG_PROTO != tls ]] || pkg_installed rsyslog-gnutls || { DETAIL="rsyslog-gnutls (TLS support) is not installed"; return 1; }
    if [[ ! -f $F_RSYSLOG_REMOTE ]]; then DETAIL="not sending logs to $(remote_target) yet"; return 1; fi
    [[ $(<"$F_RSYSLOG_REMOTE") == "$(remote_conf)" ]] || { DETAIL="forwarding is set up differently from your settings ($(remote_target))"; return 1; }
    # shellcheck disable=SC2086
    kv_effective ForwardToSyslog $JOURNALD_FILES
    [[ ${KV_VAL,,} == yes ]] || { DETAIL="the journal is not passed on to rsyslog"; return 1; }
    if have_systemd && ! systemctl is-active --quiet rsyslog; then DETAIL="rsyslog is not running"; return 1; fi
    DETAIL="sending logs to $(remote_target)"
    return 0
}
apply_x_remote_log() {
    if [[ $REMOTE_LOG != on ]]; then
        remove_file "$F_RSYSLOG_REMOTE" || return 1
        flag rsyslog
        return 0
    fi
    if ! valid_host "$REMOTE_LOG_HOST"; then note "  ✘ no log server set — choose one in Settings → Remote logging"; return 1; fi
    apt_install rsyslog || return 1
    if [[ $REMOTE_LOG_PROTO == tls ]]; then apt_install rsyslog-gnutls ca-certificates || return 1; fi
    write_file "$F_RSYSLOG_REMOTE" "$(remote_conf)" 0644 || return 1
    kv_edit "$F_JOURNALD" ForwardToSyslog "ForwardToSyslog=yes" "$MANAGED_HDR"$'\n'"[Journal]" || return 1
    flag journald
    if ((!DRY_RUN)) && have rsyslogd && ! rsyslogd -N1 >>"$RUN_LOG" 2>&1; then
        note "  ✘ rsyslog rejected the forwarding rule — rolled back"
        restore_from_run "$F_RSYSLOG_REMOTE"
        return 1
    fi
    # an outgoing-deny firewall must let the logs out
    if pkg_installed ufw && { [[ $UFW_OUTGOING == deny ]] || grep -Eqs '^DEFAULT_OUTPUT_POLICY="(DROP|REJECT)"' /etc/default/ufw; }; then
        local p=$REMOTE_LOG_PROTO
        [[ $p == tls ]] && p=tcp
        ufw_rule "allow logs out to port $REMOTE_LOG_PORT/$p" allow out "$REMOTE_LOG_PORT/$p" comment 'remote logging (cis-hardening)'
    fi
    [[ $REMOTE_LOG_PROTO == tls ]] || note "  ℹ $REMOTE_LOG_PROTO sends logs unencrypted — use it only on a trusted network, or choose tls"
    flag rsyslog
}
FIX[remote_log]="On: installs rsyslog, adds a forwarding rule in $F_RSYSLOG_REMOTE (with a 256 MB disk queue for when the server is down), passes the journal to rsyslog and restarts it. Off: removes the rule. The server, port and protocol come from Settings → Remote logging."

# =================================================================================
#  Control registry
#  reg ID SECTION LEVEL PROFILES KIND ARGS "TITLE" "RISK" "DESCRIPTION"
#    LEVEL    1 | 2 | S1W2 (L1 on servers, L2 on workstations) | S2W1
#             E = optional extra shown inside a CIS section (never counted, never pre-selected)
#    PROFILES SW | S | W
#    RISK     empty, or a short warning shown in amber (risky controls are never
#             pre-selected when the feature is detected in use)
# =================================================================================
S_KEYS=(1 2 3 4 5 6 7 X)
declare -A S_TITLE=([1]="Initial Setup" [2]="Services" [3]="Network" [4]="Host Firewall (UFW)"
    [5]="Access Control" [6]="Logging & Auditing" [7]="System Maintenance" [X]="Extras (beyond CIS)")
declare -A S_COLOR=([1]=81 [2]=213 [3]=141 [4]=209 [5]=221 [6]=120 [7]=75 [X]=203)
declare -A S_OPEN=([1]=1 [2]=0 [3]=0 [4]=0 [5]=1 [6]=0 [7]=0 [X]=0)

C_ID=() C_SEC=() C_LVL=() C_PROF=() C_KIND=() C_ARGS=() C_TITLE=() C_RISK=() C_DESC=()
C_STATUS=() C_DETAIL=() C_SEL=() C_INUSE=() C_PHASE=()
reg() {
    local i=${#C_ID[@]}
    C_ID[i]=$1 C_SEC[i]=$2 C_LVL[i]=$3 C_PROF[i]=$4 C_KIND[i]=$5 C_ARGS[i]=$6
    C_TITLE[i]=$7 C_RISK[i]=${8:-} C_DESC[i]=${9:-}
    C_STATUS[i]=unknown C_DETAIL[i]="" C_SEL[i]=0 C_INUSE[i]=0 C_PHASE[i]=5 C_CUSTOM[i]=0
}
phase() { C_PHASE[${#C_ID[@]} - 1]=$1; } # execution order tweak for the last registered control

register_controls() {
local KV_PWQ="/etc/security/pwquality.conf.d/*.conf /etc/security/pwquality.conf^/etc/security/pwquality.conf^^"
local KV_LOGIN="/etc/login.defs^/etc/login.defs^^"
local KV_AUD="/etc/audit/auditd.conf^/etc/audit/auditd.conf^^"
local KV_JRN="/etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf^$F_JOURNALD^$MANAGED_HDR\\n[Journal]^"
local KV_FL="/etc/security/faillock.conf^/etc/security/faillock.conf^^"
local MODTXT="Unused kernel modules widen the attack surface; disabling them prevents an attacker (or a mounted image) from loading vulnerable code."

# ── 1 Initial Setup ───────────────────────────────────────────────────────────────
reg 1.1.1.1 1 1 SW mod cramfs "cramfs kernel module unavailable" "" "$MODTXT"
reg 1.1.1.2 1 1 SW mod freevxfs "freevxfs kernel module unavailable" "" "$MODTXT"
reg 1.1.1.3 1 1 SW mod hfs "hfs kernel module unavailable" "" "$MODTXT"
reg 1.1.1.4 1 1 SW mod hfsplus "hfsplus kernel module unavailable" "" "$MODTXT"
reg 1.1.1.5 1 1 SW mod jffs2 "jffs2 kernel module unavailable" "" "$MODTXT"
reg 1.1.1.6 1 2 SW mod overlay "overlay kernel module unavailable" "Breaks Docker, Podman and LXC" "$MODTXT Overlayfs is required by container engines — leave it alone on container hosts."
reg 1.1.1.7 1 2 SW mod squashfs "squashfs kernel module unavailable" "Breaks snap packages" "$MODTXT Ubuntu snaps are squashfs images, so this breaks every snap."
reg 1.1.1.8 1 2 SW mod udf "udf kernel module unavailable" "Blocks DVD / UDF media" "$MODTXT"
reg 1.1.1.9 1 S1W2 SW mod usb-storage "usb-storage kernel module unavailable" "Blocks USB drives" "Prevents USB mass storage from being mounted, a common route for data theft and malware. USB keyboards and mice keep working."
reg 1.1.1.10 1 2 SW mod "afs ceph exfat gfs2" "Uncommon filesystems unavailable (afs, ceph, exfat, gfs2)" "" "$MODTXT"
reg 1.1.2.1 1 1 SW mount "/tmp|nodev,nosuid,noexec" "/tmp mounted nodev, nosuid, noexec" "Some installers run from /tmp" "A separate /tmp with restrictive options stops users running binaries or creating devices in a world-writable location."
reg 1.1.2.2 1 1 SW mount "/dev/shm|nodev,nosuid,noexec" "/dev/shm mounted nodev, nosuid, noexec" "" "Shared memory is world-writable; these options stop it being used to stage executables."
reg 1.1.2.3 1 1 SW mount "/home|nodev,nosuid" "/home mounted nodev, nosuid" "" "Users must not be able to create device files or SUID programs in their home directories."
reg 1.1.2.4 1 1 SW mount "/var|nodev,nosuid" "/var mounted nodev, nosuid" "" "Prevents device files and SUID programs on /var."
reg 1.1.2.5 1 1 SW mount "/var/tmp|nodev,nosuid,noexec" "/var/tmp mounted nodev, nosuid, noexec" "" "/var/tmp is world-writable and survives reboots; restrict it like /tmp."
reg 1.1.2.6 1 1 SW mount "/var/log|nodev,nosuid,noexec" "/var/log mounted nodev, nosuid, noexec" "" "Log storage never needs executables or device files."
reg 1.1.2.7 1 1 SW mount "/var/log/audit|nodev,nosuid,noexec" "/var/log/audit mounted nodev, nosuid, noexec" "" "Protects the audit trail partition."
reg 1.3.1.1 1 1 SW pkg_present "apparmor apparmor-utils" "AppArmor installed" "" "AppArmor confines programs to a limited set of resources (mandatory access control)."
reg 1.3.1.2 1 1 SW grub "apparmor=1 security=apparmor" "AppArmor enabled in the bootloader" "Reboot required" "Ensures AppArmor is active from the earliest point of boot."
reg 1.3.1.3 1 1 SW fn aa_loaded "AppArmor profiles loaded, no unconfined processes" "" "Every process that has a profile must actually run confined by it (enforce or complain mode)."
reg 1.3.1.4 1 2 SW fn aa_enforce "All AppArmor profiles enforcing" "Apps with incomplete profiles may fail" "Complain mode only logs violations; enforce mode blocks them."
reg 1.4.1 1 1 SW fn grub_pw "Bootloader password set" "" "Without a GRUB password anyone at the console can edit boot parameters (e.g. init=/bin/bash). Set it manually: grub-mkpasswd-pbkdf2 then /etc/grub.d/40_custom."
reg 1.4.2 1 1 SW perm "/boot/grub/grub.cfg|0600|root|root" "Bootloader config readable by root only" "" "grub.cfg can reveal boot parameters and password hashes."
reg 1.5.1 1 1 SW sysctl "kernel.randomize_va_space=2" "Address space layout randomisation (ASLR) enabled" "" "Randomising memory layout makes memory-corruption exploits far harder to write."
reg 1.5.2 1 1 SW sysctl "kernel.yama.ptrace_scope=1+" "ptrace restricted to parent processes" "" "Stops one process from attaching to and reading the memory of another process it did not start."
reg 1.5.3 1 1 SW fn coredump "Core dumps restricted" "" "Core dumps can contain passwords and keys; SUID programs must never dump core."
reg 1.5.4 1 1 SW pkg_absent "prelink" "prelink not installed" "" "prelink modifies binaries, which interferes with integrity checking (AIDE)."
reg 1.5.5 1 1 SW fn apport "Automatic error reporting (Apport) disabled" "" "Apport collects crash data that may contain sensitive information and sends it off the machine."
reg 1.6.1 1 1 SW fn motd "Message of the day hides system details" "" "Banners that reveal OS and kernel versions help attackers pick exploits."
reg 1.6.2 1 1 SW fn issue "Local login banner configured" "" "Shows an 'authorised use only' warning before console login, without OS details."
reg 1.6.3 1 1 SW fn issue_net "Remote login banner configured" "" "Shows a warning before SSH login (used by the Banner setting), without OS details."
reg 1.6.4 1 1 SW perm "/etc/motd|0644|root|root" "/etc/motd permissions" "" "Banner files must not be writable by non-root users."
reg 1.6.5 1 1 SW perm "/etc/issue|0644|root|root" "/etc/issue permissions" "" "Banner files must not be writable by non-root users."
reg 1.6.6 1 1 SW perm "/etc/issue.net|0644|root|root" "/etc/issue.net permissions" "" "Banner files must not be writable by non-root users."

# ── 2 Services ────────────────────────────────────────────────────────────────────
local SVC="Every network service that is not needed is attack surface. Removing the package is the most reliable way to keep it off."
reg 2.1.1 2 S1W2 SW pkg_absent "autofs|autofs" "autofs not in use" "" "$SVC"
reg 2.1.2 2 S1W2 SW pkg_absent "avahi-daemon|avahi-daemon.service avahi-daemon.socket" "Avahi (mDNS) not in use" "" "$SVC"
reg 2.1.3 2 1 SW pkg_absent "isc-dhcp-server|isc-dhcp-server" "DHCP server not in use" "" "$SVC"
reg 2.1.4 2 1 SW pkg_absent "bind9|named" "DNS server (bind9) not in use" "" "$SVC"
reg 2.1.5 2 1 SW pkg_absent "dnsmasq|dnsmasq" "dnsmasq not in use" "libvirt / LXD may depend on it" "$SVC"
reg 2.1.6 2 1 SW pkg_absent "vsftpd|vsftpd" "FTP server not in use" "" "$SVC FTP sends credentials in clear text."
reg 2.1.7 2 1 SW pkg_absent "slapd|slapd" "LDAP server not in use" "" "$SVC"
reg 2.1.8 2 1 SW pkg_absent "dovecot-imapd dovecot-pop3d|dovecot" "IMAP / POP3 server not in use" "" "$SVC"
reg 2.1.9 2 1 SW pkg_absent "nfs-kernel-server|nfs-server" "NFS server not in use" "" "$SVC"
reg 2.1.10 2 1 SW pkg_absent "ypserv|ypserv" "NIS server not in use" "" "$SVC NIS is unencrypted and obsolete."
reg 2.1.11 2 S1W2 SW pkg_absent "cups|cups.service cups.socket" "Print server (CUPS) not in use" "" "$SVC"
reg 2.1.12 2 1 SW pkg_absent "rpcbind|rpcbind.service rpcbind.socket" "rpcbind not in use" "Needed by NFS clients" "$SVC"
reg 2.1.13 2 1 SW svc_masked "rsync.service" "rsync daemon not in use" "" "The rsync client is kept; only the network daemon is masked."
reg 2.1.14 2 1 SW pkg_absent "samba|smbd" "Samba server not in use" "" "$SVC"
reg 2.1.15 2 1 SW pkg_absent "snmpd|snmpd" "SNMP server not in use" "" "$SVC"
reg 2.1.16 2 1 SW pkg_absent "tftpd-hpa|tftpd-hpa" "TFTP server not in use" "" "$SVC TFTP has no authentication."
reg 2.1.17 2 1 SW pkg_absent "squid|squid" "Web proxy (squid) not in use" "" "$SVC"
reg 2.1.18 2 1 SW pkg_absent "apache2 nginx|apache2 nginx" "Web server not in use" "Removes your web server!" "$SVC Skip this on hosts that serve web traffic."
reg 2.1.19 2 1 SW pkg_absent "xinetd|xinetd" "xinetd not in use" "" "$SVC"
reg 2.1.20 2 S2W1 S pkg_absent "xserver-common" "X Window server not installed" "Removes the graphical desktop" "Servers do not need a graphical stack."
reg 2.1.21 2 1 SW fn mta_local "Mail server accepts local mail only" "" "A mail transfer agent listening on the network can be abused as a relay."
local CLI="Legacy clients send credentials in clear text or are rarely needed; remove them."
reg 2.2.1 2 1 SW pkg_absent "nis" "NIS client not installed" "" "$CLI"
reg 2.2.2 2 1 SW pkg_absent "rsh-client" "rsh client not installed" "" "$CLI"
reg 2.2.3 2 1 SW pkg_absent "talk" "talk client not installed" "" "$CLI"
reg 2.2.4 2 1 SW pkg_absent "telnet inetutils-telnet" "telnet client not installed" "" "$CLI"
reg 2.2.5 2 1 SW pkg_absent "ldap-utils" "LDAP client tools not installed" "" "$CLI"
reg 2.2.6 2 1 SW pkg_absent "ftp tnftp" "FTP client not installed" "" "$CLI"
reg 2.3.1 2 1 SW fn timesync "Exactly one time-sync daemon running" "" "Accurate time is essential for log correlation, Kerberos and TLS. Two daemons fight each other."
reg 2.4.1.1 2 1 SW svc "cron.service" "cron daemon enabled and running" "" "Scheduled jobs (log rotation, AIDE checks, updates) depend on cron."
reg 2.4.1.2 2 1 SW perm "/etc/crontab|0600|root|root" "/etc/crontab permissions" "" "Only root should read or change the system crontab."
reg 2.4.1.3 2 1 SW perm "/etc/cron.hourly|0700|root|root" "/etc/cron.hourly permissions" "" "Only root should read or change scheduled jobs."
reg 2.4.1.4 2 1 SW perm "/etc/cron.daily|0700|root|root" "/etc/cron.daily permissions" "" "Only root should read or change scheduled jobs."
reg 2.4.1.5 2 1 SW perm "/etc/cron.weekly|0700|root|root" "/etc/cron.weekly permissions" "" "Only root should read or change scheduled jobs."
reg 2.4.1.6 2 1 SW perm "/etc/cron.monthly|0700|root|root" "/etc/cron.monthly permissions" "" "Only root should read or change scheduled jobs."
reg 2.4.1.7 2 1 SW perm "/etc/cron.d|0700|root|root" "/etc/cron.d permissions" "" "Only root should read or change scheduled jobs."
reg 2.4.1.8 2 1 SW fn cron_allow "crontab restricted to authorised users" "Other users lose crontab access" "An allow-list is safer than a deny-list for who may schedule jobs."
reg 2.4.2.1 2 1 SW fn at_allow "at restricted to authorised users" "" "Same allow-list principle for the at scheduler."

# ── 3 Network ─────────────────────────────────────────────────────────────────────
reg 3.1.2 3 S1W2 SW fn wireless "Wireless interfaces disabled" "Disables Wi-Fi" "Servers should not have active radios that bypass the wired network's controls."
reg 3.1.3 3 S1W2 SW pkg_absent "bluez|bluetooth.service" "Bluetooth not in use" "Disables Bluetooth" "Bluetooth has a long history of remotely exploitable bugs."
reg 3.2.1 3 2 SW mod dccp "DCCP protocol module unavailable" "" "Rarely used transport protocols have had serious kernel vulnerabilities."
reg 3.2.2 3 2 SW mod tipc "TIPC protocol module unavailable" "" "Rarely used transport protocols have had serious kernel vulnerabilities."
reg 3.2.3 3 2 SW mod rds "RDS protocol module unavailable" "" "Rarely used transport protocols have had serious kernel vulnerabilities."
reg 3.2.4 3 2 SW mod sctp "SCTP protocol module unavailable" "" "Rarely used transport protocols have had serious kernel vulnerabilities."
reg 3.3.1 3 1 SW sysctl "net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0" "IP forwarding disabled" "Breaks Docker, VPN gateways and routers" "A host that is not a router must not forward packets between interfaces."
reg 3.3.2 3 1 SW sysctl "net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0" "Packet redirect sending disabled" "" "Only routers should send ICMP redirects."
reg 3.3.3 3 1 SW sysctl "net.ipv4.icmp_ignore_bogus_error_responses=1" "Bogus ICMP responses ignored" "" "Prevents log flooding from malformed ICMP error messages."
reg 3.3.4 3 1 SW sysctl "net.ipv4.icmp_echo_ignore_broadcasts=1" "Broadcast ICMP requests ignored" "" "Stops the host taking part in Smurf amplification attacks."
reg 3.3.5 3 1 SW sysctl "net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.default.accept_redirects=0 net.ipv6.conf.all.accept_redirects=0 net.ipv6.conf.default.accept_redirects=0" "ICMP redirects not accepted" "" "Forged redirects can reroute traffic through an attacker."
reg 3.3.6 3 1 SW sysctl "net.ipv4.conf.all.secure_redirects=0 net.ipv4.conf.default.secure_redirects=0" "Secure ICMP redirects not accepted" "" "Even 'secure' redirects come from gateways that may be compromised."
reg 3.3.7 3 1 SW sysctl "net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1" "Reverse path filtering enabled" "Asymmetric routing setups may drop traffic" "Drops packets whose source address could not be routed back out of the arriving interface (anti-spoofing)."
reg 3.3.8 3 1 SW sysctl "net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.default.accept_source_route=0 net.ipv6.conf.all.accept_source_route=0 net.ipv6.conf.default.accept_source_route=0" "Source-routed packets not accepted" "" "Source routing lets the sender choose the path, which can bypass network controls."
reg 3.3.9 3 1 SW sysctl "net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1" "Suspicious packets logged" "" "Logs packets with impossible source addresses, an early sign of spoofing."
reg 3.3.10 3 1 SW sysctl "net.ipv4.tcp_syncookies=1+" "TCP SYN cookies enabled" "" "Keeps the host reachable during a SYN-flood attack."
reg 3.3.11 3 1 SW sysctl "net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0" "IPv6 router advertisements not accepted" "Breaks SLAAC IPv6 addressing" "Rogue router advertisements can redirect IPv6 traffic. Use static IPv6 or DHCPv6 instead."

# ── 4 Host Firewall ───────────────────────────────────────────────────────────────
reg 4.1.1 4 1 SW pkg_present "ufw" "UFW installed" "" "Uncomplicated Firewall manages the kernel's netfilter rules."
reg 4.1.2 4 1 SW pkg_absent "iptables-persistent" "iptables-persistent not installed" "" "Running two firewall managers leads to conflicting rule sets."
reg 4.1.3 4 1 SW fn ufw_active "UFW enabled and active" "Lockout risk if SSH is not reachable" "A host firewall is the last line of defence. SSH is allowed (rate-limited) on the port sshd actually uses before UFW is switched on."
phase 7
reg 4.1.4 4 1 SW fn ufw_loopback "Loopback traffic configured" "" "Allows local services to talk over lo while dropping packets that fake a loopback source."
reg 4.1.5 4 1 SW fn ufw_ports "Rules exist for every listening port" "" "Review: every port that accepts connections should be explicitly allowed or closed. Add ports in Settings."
reg 4.1.6 4 1 SW fn ufw_default "Default deny firewall policy" "Outgoing 'deny' needs allow rules" "Anything not explicitly allowed is dropped. Outgoing policy is configurable in Settings."
phase 6

# ── 5 Access Control ─────────────────────────────────────────────────────────────
local SSHTXT="Hardens the OpenSSH server, the main remote entry point of the host."
reg 5.1.1 5 1 SW perm "/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf|0600|root|root" "sshd configuration readable by root only" "" "sshd configuration can reveal access rules and must not be changed by other users."
reg 5.1.2 5 1 SW perm "/etc/ssh/ssh_host_*_key|0600|root|root,ssh_keys" "SSH private host keys protected" "" "A stolen host key lets an attacker impersonate this server."
reg 5.1.3 5 1 SW perm "/etc/ssh/ssh_host_*_key.pub|0644|root|root" "SSH public host keys not writable" "" "Public keys must not be replaceable by other users."
reg 5.1.4 5 1 SW fn ssh_access "SSH access limited to a group" "Only members of the SSH group can log in" "Only accounts in the SSH group (default 'sshusers') may log in. The admin running this script is added automatically."
reg 5.1.5 5 1 SW sshd "banner|eq|/etc/issue.net|Banner /etc/issue.net" "SSH warning banner shown" "" "$SSHTXT Displays the legal warning before authentication."
reg 5.1.6 5 1 SW sshd "ciphers|noweak|$SSH_WEAK_CIPHERS|Ciphers AUTO" "SSH uses strong ciphers only" "Very old SSH clients may fail" "$SSHTXT CBC-mode and arcfour/3DES ciphers are removed; only GCM, ChaCha20 and CTR remain."
reg 5.1.7 5 1 SW sshd "clientaliveinterval|gt0||ClientAliveInterval 15;clientalivecountmax|gt0||ClientAliveCountMax 3" "SSH idle sessions are timed out" "" "$SSHTXT Dead or idle connections are dropped after 45 seconds of no response."
reg 5.1.8 5 S1W2 SW sshd "disableforwarding|eq|yes|DisableForwarding yes;x11forwarding|eq|no|X11Forwarding no;allowtcpforwarding|eq|no|AllowTcpForwarding no;allowagentforwarding|eq|no|AllowAgentForwarding no;allowstreamlocalforwarding|eq|no|AllowStreamLocalForwarding no;permittunnel|eq|no|PermitTunnel no;gatewayports|eq|no|GatewayPorts no" "SSH forwarding disabled (X11, agent, TCP, tunnels)" "Breaks SSH tunnels, port forwarding, X11 programs and VS Code Remote-SSH" "$SSHTXT Forwarding can be used to tunnel around firewalls. CIS asks for DisableForwarding yes; each kind is also switched off by name, because OpenSSH before 10.0 did not turn off X11 and agent forwarding with DisableForwarding alone (CVE-2025-32728), and 'sshd -T' and security scanners report the individual switches."
reg 5.1.9 5 1 SW sshd "gssapiauthentication|eq|no|GSSAPIAuthentication no" "SSH GSSAPI authentication disabled" "Breaks Kerberos SSO logins" "$SSHTXT"
reg 5.1.10 5 1 SW sshd "hostbasedauthentication|eq|no|HostbasedAuthentication no" "SSH host-based authentication disabled" "" "$SSHTXT Trusting other hosts' identity is weaker than user authentication."
reg 5.1.11 5 1 SW sshd "ignorerhosts|eq|yes|IgnoreRhosts yes" "SSH ignores .rhosts files" "" "$SSHTXT"
reg 5.1.12 5 1 SW sshd "kexalgorithms|noweak|$SSH_WEAK_KEX|KexAlgorithms AUTO" "SSH uses strong key exchange only" "Very old SSH clients may fail" "$SSHTXT SHA-1 based Diffie-Hellman is removed; post-quantum hybrids are preferred where supported."
reg 5.1.13 5 1 SW sshd "logingracetime|range|1-60|LoginGraceTime 60" "SSH login grace time ≤ 60 s" "" "$SSHTXT Limits how long an unauthenticated connection can hold a slot."
reg 5.1.14 5 1 SW sshd "loglevel|in|verbose,info|LogLevel VERBOSE" "SSH logging level VERBOSE" "" "$SSHTXT VERBOSE records the key fingerprint used for each login."
reg 5.1.15 5 1 SW sshd "macs|noweak|$SSH_WEAK_MACS|MACs AUTO" "SSH uses strong MACs only" "Very old SSH clients may fail" "$SSHTXT MD5, SHA-1 and 64-bit UMAC are removed."
reg 5.1.16 5 1 SW sshd "maxauthtries|range|1-4|MaxAuthTries 4" "SSH MaxAuthTries ≤ 4" "" "$SSHTXT Slows brute-force attacks."
reg 5.1.17 5 1 SW sshd "maxsessions|range|1-10|MaxSessions 10" "SSH MaxSessions ≤ 10" "" "$SSHTXT Limits concurrent sessions per connection."
reg 5.1.18 5 1 SW sshd "maxstartups|startups|10:30:60|MaxStartups 10:30:60" "SSH MaxStartups 10:30:60" "" "$SSHTXT Randomly drops new unauthenticated connections under load (DoS protection)."
reg 5.1.19 5 1 SW sshd "permitemptypasswords|eq|no|PermitEmptyPasswords no" "SSH rejects empty passwords" "" "$SSHTXT"
reg 5.1.20 5 1 SW sshd "permitrootlogin|eq|no|PermitRootLogin no" "SSH root login disabled" "root can no longer SSH in" "$SSHTXT Admins log in with their own account and use sudo, leaving an audit trail."
reg 5.1.21 5 1 SW sshd "permituserenvironment|eq|no|PermitUserEnvironment no" "SSH user environment disabled" "" "$SSHTXT Users could otherwise set LD_PRELOAD-style variables for sshd."
reg 5.1.22 5 1 SW sshd "usepam|eq|yes|UsePAM yes" "SSH uses PAM" "" "$SSHTXT Required for faillock, account expiry and 2FA."
reg 5.1.2FA 5 E SW fn totp "SSH 2FA with authenticator app" "Changes SSH logins; not for key-only SSH" "Optional extra, not a CIS control. After you apply it, every user who logs in over SSH is offered 2FA setup (a QR code for an authenticator app, plus backup codes). They may skip it, and are asked again at each login until it is done. Once set up, their SSH password logins need the password and a 6-digit code. Logins with an SSH key are not asked for a code."
reg 5.2.1 5 1 SW pkg_present "sudo" "sudo installed" "" "sudo gives administrators audited, per-command root access."
reg 5.2.2 5 1 SW fn sudo_pty "sudo commands use a pseudo-terminal" "" "Stops a program run with sudo from injecting keystrokes into your terminal after it exits."
reg 5.2.3 5 1 SW fn sudo_log "sudo log file configured" "" "A dedicated log of every sudo command."
reg 5.2.4 5 2 SW fn sudo_nopasswd "sudo requires a password" "" "Review: NOPASSWD rules let anyone with the session (or a stolen key) become root."
reg 5.2.5 5 1 SW fn sudo_reauth "sudo re-authentication not disabled" "" "Review: '!authenticate' removes the password prompt entirely."
reg 5.2.6 5 1 SW fn sudo_timeout "sudo credential cache ≤ 15 min" "" "Limits how long sudo remembers your password."
reg 5.2.7 5 1 SW fn su_restrict "su restricted to an empty group" "Users can no longer 'su' (sudo still works)" "Forces privilege escalation through sudo, which is logged."
reg 5.3.1 5 1 SW pkg_present "libpam-pwquality" "libpam-pwquality installed" "" "Provides password-strength checking."
reg 5.3.2.1 5 1 SW fn faillock "pam_faillock enabled" "Accounts lock after 5 failures (15 min)" "Locks an account after repeated failed logins to stop password guessing."
reg 5.3.2.2 5 1 SW fn pwquality_on "pam_pwquality enabled" "" "Password changes are checked against the strength rules below."
reg 5.3.2.3 5 1 SW fn pwhistory "pam_pwhistory remembers 24 passwords" "" "Stops users cycling back to an old password."
reg 5.3.3.1 5 1 SW kv "${KV_FL}deny|range|1-5|deny = 5|3;unlock_time|ge|900|unlock_time = 900|600" "faillock: lock after ≤ 5 failures for ≥ 15 min" "" "Lockout thresholds for pam_faillock."
reg 5.3.3.2.1 5 1 SW kv "${KV_PWQ}difok|ge|2|difok = 2|1" "New passwords differ by ≥ 2 characters" "" "Password strength rule (pwquality)."
reg 5.3.3.2.2 5 1 SW kv "${KV_PWQ}minlen|ge|14|minlen = 14|8" "Minimum password length 14" "" "Length is the single most effective password-strength factor."
reg 5.3.3.2.3 5 1 SW kv "${KV_PWQ}minclass|ge|3|minclass = 3|0" "Passwords use ≥ 3 character classes" "" "Requires a mix of upper, lower, digits and symbols."
reg 5.3.3.2.4 5 1 SW kv "${KV_PWQ}maxrepeat|range|1-3|maxrepeat = 3|0" "No more than 3 repeated characters" "" "Rejects passwords like 'aaaa1111'."
reg 5.3.3.2.5 5 1 SW kv "${KV_PWQ}maxsequence|range|1-3|maxsequence = 3|0" "No sequences longer than 3" "" "Rejects passwords like 'abcd1234'."
reg 5.3.3.2.6 5 1 SW kv "${KV_PWQ}dictcheck|ge|1|dictcheck = 1|1" "Dictionary check enabled" "" "Rejects passwords found in the cracklib dictionary."
reg 5.3.3.2.7 5 1 SW kv "${KV_PWQ}enforce_for_root|flag||enforce_for_root" "Password rules apply to root" "" "Root's own password changes must follow the same rules."
reg 5.3.3.3 5 1 SW fn nullok "pam_unix rejects empty passwords (no nullok)" "" "With nullok an account with an empty password can log in."
reg 5.3.3.4 5 1 SW fn pam_hash "pam_unix uses a strong hash (yescrypt)" "" "Passwords are stored with a slow, modern hashing algorithm."
reg 5.4.1.1 5 1 SW kv "${KV_LOGIN}PASS_MAX_DAYS|range|1-365|PASS_MAX_DAYS	365|99999" "Passwords expire within 365 days (new accounts)" "" "Sets the default for new accounts. Existing accounts are listed for review, not changed."
reg 5.4.1.2 5 1 SW kv "${KV_LOGIN}PASS_MIN_DAYS|ge|1|PASS_MIN_DAYS	1|0" "Minimum days between password changes ≥ 1" "" "Stops a user changing their password 24 times in a row to defeat password history."
reg 5.4.1.3 5 1 SW kv "${KV_LOGIN}PASS_WARN_AGE|ge|7|PASS_WARN_AGE	7|7" "Password expiry warning ≥ 7 days" "" "Users are warned a week before their password expires."
reg 5.4.1.4 5 1 SW kv "${KV_LOGIN}ENCRYPT_METHOD|in|yescrypt,sha512|ENCRYPT_METHOD YESCRYPT" "Strong password hashing in login.defs" "" "Used by passwd/chpasswd when creating hashes."
reg 5.4.1.5 5 1 SW fn inactive "Inactive accounts lock after ≤ 45 days" "" "Accounts whose password expired 45 days ago are disabled automatically."
reg 5.4.1.6 5 1 SW fn pw_future "Last password change dates are in the past" "" "Review: a future date can hide an expired password."
reg 5.4.2.1 5 1 SW fn uid0 "root is the only UID 0 account" "" "Review: any other UID 0 account is a hidden root."
reg 5.4.2.2 5 1 SW fn gid0 "root is the only account with GID 0" "" "Review."
reg 5.4.2.3 5 1 SW fn grp0 "group root is the only GID 0 group" "" "Review."
reg 5.4.2.4 5 1 SW fn root_access "root account access is controlled" "" "root must have a password or be locked — never an empty one."
reg 5.4.2.5 5 1 SW fn root_path "root PATH integrity" "" "Review: writable or relative directories in root's PATH allow command hijacking."
reg 5.4.2.6 5 1 SW fn root_umask "root umask is 0027 or stricter" "" "Files root creates should not be group-writable or world-readable."
reg 5.4.2.7 5 1 SW fn sys_shell "System accounts have no login shell" "" "Service accounts must not be usable for interactive logins."
reg 5.4.2.8 5 1 SW fn sys_locked "Accounts without a login shell are locked" "" "Defence in depth for service accounts."
reg 5.4.3.1 5 1 SW fn nologin_shells "nologin is not listed in /etc/shells" "" "Programs treat shells in /etc/shells as valid login shells."
reg 5.4.3.2 5 1 SW fn tmout "Idle shells time out after ≤ 15 min" "Idle terminals close" "Unattended root shells are a classic insider risk."
reg 5.4.3.3 5 1 SW fn umask "Default user umask 027 or stricter" "" "New files are not readable by other users by default."

# ── 6 Logging & Auditing ─────────────────────────────────────────────────────────
reg 6.1.1 6 1 SW svc "systemd-journald.service" "journald running" "" "The systemd journal collects all system logs."
reg 6.1.2 6 1 SW kv "${KV_JRN}Storage|eq|persistent|Storage=persistent" "Journal stored persistently" "" "Logs survive reboots so incidents can be investigated."
reg 6.1.3 6 1 SW kv "${KV_JRN}Compress|eq|yes|Compress=yes|yes" "Large journal entries compressed" "" "Keeps log storage from filling the disk."
reg 6.1.4 6 1 SW fn logperms "Log files are not group- or world-accessible" "" "Logs often contain user names, IPs and occasionally secrets."
local AUD="auditd records security-relevant events in tamper-evident form."
reg 6.2.1.1 6 2 SW pkg_present "auditd audispd-plugins" "auditd installed" "" "$AUD"
reg 6.2.1.2 6 2 SW svc "auditd.service" "auditd enabled and running" "" "$AUD"
phase 6
reg 6.2.1.3 6 2 SW grub "audit=1" "Auditing starts before auditd" "Reboot required" "Processes started before auditd are audited too."
reg 6.2.1.4 6 2 SW grub "audit_backlog_limit=8192" "Audit backlog limit ≥ 8192" "Reboot required" "Prevents losing events during boot."
reg 6.2.2.1 6 2 SW kv "${KV_AUD}max_log_file_action|eq|keep_logs|max_log_file_action = keep_logs" "Audit logs are never deleted automatically" "Logs grow until the disk-space actions fire" "Rotated audit logs are kept rather than overwritten."
reg 6.2.2.2 6 2 SW kv "${KV_AUD}disk_full_action|in|halt,single|disk_full_action = single;disk_error_action|in|syslog,single,halt|disk_error_action = single" "System stops when the audit disk is full" "Host drops to single-user if the audit disk fills" "Guarantees no unaudited activity takes place."
reg 6.2.2.3 6 2 SW kv "${KV_AUD}space_left_action|in|email,exec,single,halt|space_left_action = email;action_mail_acct|flag||action_mail_acct = @EMAIL@;admin_space_left_action|in|single,halt|admin_space_left_action = single" "Warning when audit space runs low" "" "Admins are e-mailed before the audit disk fills."
local AR="Audit rule (CIS 6.2.3). Rules are generated for this CPU architecture."
reg 6.2.3.1 6 2 SW arule scope "Audit: changes to sudoers" "" "$AR"
reg 6.2.3.2 6 2 SW arule user_emulation "Audit: actions as another user" "" "$AR"
reg 6.2.3.3 6 2 SW arule sudo_log_file "Audit: changes to the sudo log" "" "$AR"
reg 6.2.3.4 6 2 SW arule time-change "Audit: date and time changes" "" "$AR"
reg 6.2.3.5 6 2 SW arule system-locale "Audit: network environment changes" "" "$AR"
reg 6.2.3.6 6 2 SW arule privileged "Audit: use of privileged commands" "" "$AR One rule per SUID/SGID binary found on local filesystems."
reg 6.2.3.7 6 2 SW arule access "Audit: unsuccessful file access" "" "$AR"
reg 6.2.3.8 6 2 SW arule identity "Audit: user and group changes" "" "$AR"
reg 6.2.3.9 6 2 SW arule perm_mod "Audit: permission changes" "" "$AR"
reg 6.2.3.10 6 2 SW arule mounts "Audit: filesystem mounts" "" "$AR"
reg 6.2.3.11 6 2 SW arule session "Audit: session initiation" "" "$AR"
reg 6.2.3.12 6 2 SW arule logins "Audit: login and logout events" "" "$AR"
reg 6.2.3.13 6 2 SW arule delete "Audit: file deletion by users" "" "$AR"
reg 6.2.3.14 6 2 SW arule MAC-policy "Audit: AppArmor policy changes" "" "$AR"
reg 6.2.3.15 6 2 SW arule perm_chng "Audit: chcon, setfacl, chacl, usermod" "" "$AR"
reg 6.2.3.19 6 2 SW arule kernel_modules "Audit: kernel module loading" "" "$AR"
reg 6.2.3.20 6 2 SW fn audit_immutable "Audit configuration is immutable" "Rule changes need a reboot" "'-e 2' locks the rules until reboot so an attacker cannot silently disable auditing."
phase 8
reg 6.2.3.21 6 2 SW fn audit_sync "Running audit rules match the disk" "" "Detects rules that were changed but never loaded."
phase 8
reg 6.2.4 6 2 SW perm "/var/log/audit|0750|root|root,adm;/var/log/audit/*|0640|root|root,adm;/etc/audit/*.conf /etc/audit/rules.d/*.rules|0640|root|root" "Audit logs and configuration protected" "" "Only root (and the adm group for logs) may read audit data."
reg 6.2.5 6 2 SW perm "/usr/sbin/auditctl /usr/sbin/aureport /usr/sbin/ausearch /usr/sbin/autrace /usr/sbin/auditd /usr/sbin/augenrules|0755|root|root" "Audit tools not writable" "" "Tampered audit tools could hide activity."
reg 6.3.1 6 1 SW fn aide_tools "AIDE protects the audit tools" "" "SHA-512 checksums of the audit tools detect tampering."
reg 6.3.2 6 1 SW fn aide_init "AIDE installed with a baseline" "Initial scan takes several minutes" "File integrity monitoring detects unexpected changes to system files."
phase 9
reg 6.3.3 6 1 SW fn aide_cron "File integrity checked daily" "" "The baseline is only useful if it is compared regularly."
phase 9
local DSK="Optional extra, not a CIS control. Logging, auditing, antivirus signatures and package caches all live under /var and grow over time. A partition that is too small fills up, and a full disk stops services — with strict auditing it stops the whole system. Sizes shown are what this tool's features need."
reg 6.4.1 6 E SW disk "/" "Disk space: / (root)" "" "$DSK"
reg 6.4.2 6 E SW disk "/var" "Disk space: /var" "" "$DSK"
reg 6.4.3 6 E SW disk "/var/log" "Disk space: /var/log" "" "$DSK"
reg 6.4.4 6 E SW disk "/var/log/audit" "Disk space: /var/log/audit" "" "$DSK"
reg 6.4.5 6 E SW disk "/var/tmp" "Disk space: /var/tmp" "" "$DSK"
reg 6.4.6 6 E SW disk "/tmp" "Disk space: /tmp" "" "$DSK"
reg 6.4.7 6 E SW disk "/boot" "Disk space: /boot" "" "$DSK Kernel updates and initramfs rebuilds need free room in /boot."
reg 6.4.8 6 E SW fn log_tuned "Log retention sized to the disk" "Older logs are deleted sooner" "Optional extra, not a CIS control. Keeps logs from filling the disk: the journal gets a size and age limit, rotated log files are compressed and capped, audit logs warn early when space runs low, and old package files are cleaned up. Automatic mode picks values from the size of the log partition; switch to manual in Settings → Log rotation to set your own."
phase 8
reg 6.4.9 6 E SW fn remote_log "Logs sent to a remote log server" "Needs a reachable log server" "Optional extra. A copy of every log message goes to a central log server, so an attacker who gets root here cannot erase the evidence, and the logs survive a full or failed disk. Switch it on or off and set the server in Settings → Remote logging, then apply this control."

# ── 7 System Maintenance ─────────────────────────────────────────────────────────
local PF="Account databases must not be writable (or, for shadow files, readable) by ordinary users."
reg 7.1.1 7 1 SW perm "/etc/passwd /etc/passwd-|0644|root|root" "/etc/passwd permissions" "" "$PF"
reg 7.1.2 7 1 SW perm "/etc/group /etc/group-|0644|root|root" "/etc/group permissions" "" "$PF"
reg 7.1.3 7 1 SW perm "/etc/shadow /etc/shadow-|0640|root|shadow,root" "/etc/shadow permissions" "" "$PF"
reg 7.1.4 7 1 SW perm "/etc/gshadow /etc/gshadow-|0640|root|shadow,root" "/etc/gshadow permissions" "" "$PF"
reg 7.1.5 7 1 SW perm "/etc/shells|0644|root|root" "/etc/shells permissions" "" "$PF"
reg 7.1.6 7 1 SW perm "/etc/security/opasswd /etc/security/opasswd.old|0600|root|root" "/etc/security/opasswd permissions" "" "Old password hashes are just as sensitive as current ones."
reg 7.1.11 7 1 SW fn ww "World-writable files and directories secured" "" "World-writable files can be altered by anyone; world-writable directories need the sticky bit."
reg 7.1.12 7 1 SW fn unowned "No unowned files or directories" "" "Review: files without a valid owner are picked up by the next account to receive that UID."
reg 7.1.13 7 1 SW fn suid "SUID / SGID programs reviewed" "" "Review: every SUID binary is a potential privilege escalation path."
reg 7.2.1 7 1 SW fn shadowed "Accounts use shadowed passwords" "" "Password hashes belong in /etc/shadow, not the world-readable /etc/passwd."
reg 7.2.2 7 1 SW fn empty_pw "No accounts with empty passwords" "" "An empty password field allows login without a password."
reg 7.2.3 7 1 SW fn groups_exist "All primary groups exist" "" "Review."
reg 7.2.4 7 1 SW fn shadow_grp "shadow group is empty" "" "Review: members of 'shadow' can read all password hashes."
reg 7.2.5 7 1 SW fn dups "No duplicate UIDs, GIDs or names" "" "Review: duplicates break accountability."
reg 7.2.9 7 1 SW fn homes "Home directories exist, owned, mode ≤ 0750" "" "Users must not be able to read or modify each other's files."
reg 7.2.10 7 1 SW fn dotfiles "User dot files secured" "" ".rhosts/.forward are reported; .netrc and history files are made private."

# ── X Extras (the v1 features that go beyond CIS) ────────────────────────────────
reg X.1 X 1 SW fn v1_leftovers "Undo risky v1.0 settings" "" "v1.0 blacklisted vfat (breaks UEFI /boot/efi) and squashfs (breaks snaps), added 'nousb' to the kernel, hid /proc with hidepid and made /etc/sudoers.d untraversable. This reverts those."
reg X.2 X 1 SW fn fail2ban "Fail2Ban SSH jail" "" "Bans IPs that fail SSH login repeatedly (5 tries → 1 hour)."
reg X.3 X 1 SW fn autoupd "Automatic security updates" "" "Installs unattended-upgrades for daily security patches."
reg X.4 X 1 SW fn clamav "ClamAV antivirus" "Uses ~1 GB RAM for signatures" "Installs ClamAV with automatic signature updates."
phase 9
reg X.5 X 1 SW fn chkrootkit "Daily rootkit scan (chkrootkit)" "" "Scans for known rootkits every day and mails the result."
reg X.6 X 1 SW pkg_present "lynis" "Lynis security auditor installed" "" "Run 'sudo lynis audit system' for a second opinion and a hardening index."
reg X.7 X 1 SW fn ssh_nopass "SSH key-only logins" "Lockout risk without a working key" "Disables SSH password logins. Refuses to run unless your admin account has an authorized key."
reg X.8 X 1 SW fn lock_root "Lock root password" "" "Root can then only be reached through sudo by an admin."
reg X.9 X 1 SW fn ipv6_off "Disable IPv6" "Breaks IPv6 connectivity" "Only if the host does not use IPv6. CIS itself only asks you to decide."
reg X.10 X 1 SW sysctl "net.ipv4.icmp_echo_ignore_all=1" "Ignore all ping requests" "Breaks monitoring that relies on ping" "Hides the host from simple ping sweeps."
reg X.11 X 1 SW sysctl "kernel.kptr_restrict=2 kernel.dmesg_restrict=1 kernel.unprivileged_bpf_disabled=1+ net.core.bpf_jit_harden=2 kernel.sysrq=0 dev.tty.ldisc_autoload=0 fs.protected_fifos=2 fs.protected_regular=2 fs.protected_symlinks=1 fs.protected_hardlinks=1" "Extra kernel hardening" "" "Hides kernel pointers and logs from users, restricts eBPF and SysRq, and protects files in sticky directories."
reg X.12 X 1 SW mod "firewire_core firewire_ohci pcspkr floppy joydev" "Disable unused hardware modules" "" "FireWire (DMA attacks), PC speaker, floppy and joystick drivers are not needed on servers."
reg X.13 X 1 SW fn debsums "Schedule package integrity checks (debsums)" "Periodic scans use disk I/O" "Lynis PKGS-7370. Enables the packaged cron check. Control 2.4.1.1 checks the cron service."
reg X.14 X 1 SW pkg_present "apt-show-versions" "Enable package update visibility" "" "Lynis PKGS-7394 uses apt-show-versions to list upgradeable packages."
}

# ---- registry helpers ----------------------------------------------------------
is_extra() { [[ ${C_SEC[$1]} == X || ${C_LVL[$1]} == E ]]; } # beyond CIS: no score, no pre-selection
lvl_of() { # index → LV (numeric level for the current profile type)
    local l=${C_LVL[$1]}
    case $l in 1 | 2) LV=$l ;; E) LV=0 ;; *) if [[ $PROFILE_TYPE == S ]]; then LV=${l:1:1}; else LV=${l:3:1}; fi ;; esac
}
in_profile() {
    local i=$1 l=${C_LVL[$1]} lv
    [[ ${C_PROF[i]} == *"$PROFILE_TYPE"* ]] || return 1
    case $l in 1 | 2) lv=$l ;; E) return 0 ;; *) if [[ $PROFILE_TYPE == S ]]; then lv=${l:1:1}; else lv=${l:3:1}; fi ;; esac
    ((lv <= PROFILE_LVL))
}
selectable() {
    local i=$1
    case ${C_KIND[i]} in
        fn) declare -F "apply_x_${C_ARGS[i]}" >/dev/null ;;
        mount) [[ ${C_STATUS[i]} == fail ]] ;; # not a separate partition → needs repartitioning
        disk) return 1 ;; # a warning to act on, nothing this tool can change
        *) [[ ${C_STATUS[i]} != na ]] ;;
    esac
}
ctl_fix() {
    local i=$1
    case ${C_KIND[i]} in
        fn) echo "${FIX[${C_ARGS[i]}]:-Review only — this check cannot be fixed automatically.}" ;;
        mount) echo "${FIX[mount]}" ;;
        *) "fix_${C_KIND[i]}" ;;
    esac
}

# =================================================================================
#  State kept between runs: history, /etc snapshots, what each control changed
#  (for undoing one setting), packages added or removed, and your own values.
# =================================================================================
SNAP_DIR=/root/cis-hardening-backups # full copies of /etc, one per apply
SNAP_KEEP=10
F_HISTORY=$STATE_DIR/history
F_PKGDB=$STATE_DIR/packages
CHG_DIR=$STATE_DIR/changes
SNAPSHOT=""
CUR_ID=""  # control being audited or applied
CUSTOM=0   # set by an audit when the value is the user's own and outside the CIS range
UNDO_ID=""
C_CUSTOM=()

state_init() { mkdir -p "$CHG_DIR" && chmod 700 "$STATE_DIR"; }
prev_run() { [[ -s $F_HISTORY ]]; } # has this script changed this machine before?
ctl_index() { # id → CI (or -1)
    local i
    CI=-1
    for ((i = 0; i < NCTL; i++)); do [[ ${C_ID[i]} == "$1" ]] && { CI=$i; return 0; }; done
    return 1
}
stamp_h() { # 20261212-141500 → SH "12 Dec 2026 14:15"
    local s=$1
    SH=$(date -d "${s:0:4}-${s:4:2}-${s:6:2} ${s:9:2}:${s:11:2}" '+%-d %b %Y %H:%M' 2>/dev/null) || SH=$s
}

# ---- snapshots --------------------------------------------------------------------
take_snapshot() { # full /etc and the package list, compressed, before anything is changed → SNAPSHOT
    SNAPSHOT=""
    ((DRY_RUN)) && return 0
    mkdir -p "$SNAP_DIR" && chmod 700 "$SNAP_DIR" || return 1
    local f="$SNAP_DIR/cis-hardening-v$APP_VERSION-$RUN_ID.tar.gz" rc
    dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n' >"$RUN_DIR/packages-before.txt" 2>/dev/null
    (
        umask 077
        tar -czpf "$f" --ignore-failed-read -C / etc -C "$RUN_DIR" packages-before.txt 2>>"$RUN_LOG"
    )
    rc=$?
    # 1 only means a file changed while it was being read
    if ((rc > 1)) || [[ ! -s $f ]]; then logline "snapshot failed (tar exit $rc)"; return 1; fi
    chmod 600 "$f"
    SNAPSHOT=$f
    logline "snapshot $f"
    prune_snapshots
    return 0
}
list_snapshots() { # → SNAPS[] oldest first
    local f
    SNAPS=()
    mapfile -t SNAPS < <(for f in "$SNAP_DIR"/cis-hardening-v*.tar.gz; do
        [[ $f =~ ([0-9]{8}-[0-9]{6})\.tar\.gz$ ]] && printf '%s %s\n' "${BASH_REMATCH[1]}" "$f"
    done | sort | cut -d' ' -f2-)
}
prune_snapshots() { # keep the oldest (the machine before this script first ran) and the newest SNAP_KEEP-1
    local n k f
    list_snapshots
    n=${#SNAPS[@]}
    ((n > SNAP_KEEP)) || return 0
    for ((k = 1; k < n - (SNAP_KEEP - 1); k++)); do
        f=${SNAPS[k]}
        [[ $f == "$SNAP_DIR"/cis-hardening-v*.tar.gz ]] || continue
        rm -f -- "$f" && logline "old snapshot removed: $f"
    done
}

# ---- history ------------------------------------------------------------------------
# fields: run-id kind profile ok failed score-before score-after version snapshot summary
history_add() {
    ((DRY_RUN)) && return 0
    state_init
    printf '%s\n' "$RUN_ID$US$1${US}L$PROFILE_LVL$PROFILE_TYPE$US$2$US$3$US$4$US$5$US$APP_VERSION$US$SNAPSHOT$US$6" >>"$F_HISTORY"
    chmod 600 "$F_HISTORY"
}
last_apply() { # → LA_ID LA_PROFILE LA_OK LA_BEFORE LA_AFTER (the most recent apply), returns 1 if none
    local id kind prof ok err b a rest
    LA_ID=""
    [[ -r $F_HISTORY ]] || return 1
    while IFS=$US read -r id kind prof ok err b a rest; do
        [[ $kind == apply ]] && LA_ID=$id LA_PROFILE=$prof LA_OK=$ok LA_BEFORE=$b LA_AFTER=$a
    done <"$F_HISTORY"
    [[ -n $LA_ID ]]
}
profile_name() { # L2S → "Level 2 · Server"
    local t=Server
    [[ ${1:2:1} == W ]] && t=Workstation
    echo "Level ${1:1:1} · $t"
}

# ---- what each control changed --------------------------------------------------------
commit_journals() { # after a run: file every control's journal under that control, and note the packages
    ((DRY_RUN)) && return 0
    local j id d t a m list pv
    state_init
    for j in "$RUN_DIR"/journal/*.j; do
        [[ -s $j ]] || continue
        id=${j##*/}
        id=${id%.j}
        while IFS=$US read -r t a m list; do
            [[ $t == P ]] || continue
            for pv in $list; do pkgdb_note "$a" "${pv%%=*}" "${pv#*=}" "$id" "$m"; done
        done <"$j"
        # keep a record only if a file, a permission or a reversible command changed (packages are tracked apart)
        if grep -qE "^(D|M|X)${US}|^C${US}[012]${US}" "$j"; then
            d=$CHG_DIR/$id/$RUN_ID
            mkdir -p "$d" && cp "$j" "$d/journal"
            for a in "$RUN_DIR"/journal/"$id".j.*.diff; do cp "$a" "$d/"; done
        fi
    done
}
changed_ids() { # → CHANGED[] control ids that have recorded changes, in registry order
    local i
    CHANGED=()
    for ((i = 0; i < NCTL; i++)); do [[ -d $CHG_DIR/${C_ID[i]} ]] && CHANGED+=("${C_ID[i]}"); done
}
change_info() { # id → CH_FILES CH_CMDS CH_STUCK CH_WHEN CH_UNDOABLE (0 none, 1 fully, 2 partly)
    local id=$1 run t a rest
    CH_FILES=0 CH_CMDS=0 CH_STUCK=0 CH_WHEN="" CH_UNDOABLE=0
    for run in "$CHG_DIR/$id"/*/; do
        run=${run%/}
        [[ -f $run/journal ]] || continue
        CH_WHEN=${run##*/}
        while IFS=$US read -r t a rest; do
            case $t in
                D | M) ((CH_FILES++)) ;;
                C) case $a in 1 | 2) ((CH_CMDS++)) ;; 0) ((CH_STUCK++)) ;; esac ;;
            esac
        done <"$run/journal"
    done
    if ((CH_FILES + CH_CMDS)); then CH_UNDOABLE=1; ((CH_STUCK)) && CH_UNDOABLE=2; fi
    return 0
}
drop_records_from() { # run-id — forget the per-setting records of that run and every later one (restored away)
    local d
    for d in "$CHG_DIR"/*/*/; do
        d=${d%/}
        [[ $d == "$CHG_DIR"/?*/?* ]] || continue
        [[ ${d##*/} < $1 ]] || rm -rf -- "$d"
    done
    for d in "$CHG_DIR"/*/; do rmdir "$d" 2>/dev/null; done
    return 0
}
drop_records_of() { # run-id — forget the per-setting records of exactly that run
    local d
    for d in "$CHG_DIR"/*/"$1"/; do
        d=${d%/}
        [[ $d == "$CHG_DIR"/?*/?* ]] && rm -rf -- "$d"
    done
    for d in "$CHG_DIR"/*/; do rmdir "$d" 2>/dev/null; done
    return 0
}

# ---- undo one setting -------------------------------------------------------------------
changed_later_by() { # path line → prints the id of another control whose later change removed that line
    local d j t p e rest
    for d in "$CHG_DIR"/*/*/; do
        [[ $d == "$CHG_DIR/$UNDO_ID/"* ]] && continue
        j=$d/journal
        [[ -f $j ]] || continue
        while IFS=$US read -r t p _ _ _ e; do
            [[ $t == D && $p == "$1" ]] || continue
            if grep -qxF -- "-$2" "$d/$e" 2>/dev/null; then basename "$(dirname "$d")"; return 0; fi
        done <"$j"
    done
    return 1
}
block_at() { # position first-index length  (compares cur[] with BLK[]) → 0 if the block sits there
    local p=$1 s=$2 l=$3 j
    ((p >= 0 && p + l <= ${#cur[@]})) || return 1
    for ((j = 0; j < l; j++)); do [[ ${cur[p + j]} == "${BLK[s + j]}" ]] || return 1; done
    return 0
}
block_find() { # first-index length → BP (position of the block in cur[], -1 if absent)
    local s=$1 l=$2 p
    BP=-1
    for ((p = 0; p + l <= ${#cur[@]}; p++)); do
        block_at "$p" "$s" "$l" && { BP=$p; return 0; }
    done
    return 1
}
# reverse_file path existed mode owner diff — takes the lines a control added back out and puts
# the ones it removed back in, leaving every other line of the file alone.
reverse_file() {
    local f=$1 existed=$2 mode=$3 own=$4 df=$5 src line k=-1 pos al rl other
    local -a cur=() BLK=() HN=() RS=() RL=() AS=() AL=() REM=() ADD=()
    local re='^@@ -([0-9]+)(,([0-9]+))? \+([0-9]+)(,([0-9]+))? @@'
    [[ -r $df ]] || { note "  ✘ the record of what changed in $f is missing"; return 1; }
    src=$(planned_src "$f")
    if ((existed)) && [[ ! -e $src ]]; then
        note "  = $f no longer exists (removed with its package) — nothing to put back"
        return 0
    fi
    [[ -f $src ]] && mapfile -t cur <"$src"
    while IFS= read -r line; do
        if [[ $line =~ $re ]]; then
            ((k++))
            HN[k]=${BASH_REMATCH[4]} RS[k]=${#REM[@]} RL[k]=0 AS[k]=${#ADD[@]} AL[k]=0
        elif ((k >= 0)); then
            case $line in
                -*) REM+=("${line:1}"); ((RL[k]++)) ;;
                +*) ADD+=("${line:1}"); ((AL[k]++)) ;;
            esac
        fi
    done <"$df"
    for (( ; k >= 0; k--)); do # bottom up, so earlier line numbers stay valid
        al=${AL[k]} rl=${RL[k]}
        if ((al > 0)); then
            BLK=("${ADD[@]}")
            pos=$((HN[k] - 1))
            block_at "$pos" "${AS[k]}" "$al" || { block_find "${AS[k]}" "$al"; pos=$BP; }
            if ((pos < 0)); then
                if other=$(changed_later_by "$f" "${ADD[AS[k]]}"); then
                    note "  ✘ $f: control $other changed the same line afterwards — undo $other first"
                    return 1
                fi
                BLK=("${REM[@]}")
                if ((rl == 0)); then
                    note "  ⚠ $f: a line this script added was changed or removed since — left as it is now"
                    continue
                fi
                if block_find "${RS[k]}" "$rl"; then continue; fi # already as it was
                note "  ✘ $f was edited since (by hand or by a package update) — this part cannot be undone automatically"
                return 1
            fi
            cur=("${cur[@]:0:pos}" "${REM[@]:RS[k]:rl}" "${cur[@]:pos+al}")
        else
            BLK=("${REM[@]}")
            block_find "${RS[k]}" "$rl" && continue # the lines are already back
            pos=${HN[k]}
            ((pos > ${#cur[@]})) && pos=${#cur[@]}
            cur=("${cur[@]:0:pos}" "${REM[@]:RS[k]:rl}" "${cur[@]:pos}")
        fi
    done
    local content="" nonblank=0
    for line in "${cur[@]}"; do
        content+=$line$'\n'
        [[ $line =~ [^[:space:]] ]] && nonblank=1
    done
    if ((!nonblank)) && { ((!existed)) || created_by_script "$f"; }; then remove_file "$f"; return; fi # we created it and nothing else is left in it
    if [[ -e $f ]]; then write_file "$f" "$content"; else write_file "$f" "$content" "$mode" "$own"; fi
}
undo_control() { # control-id — reverses everything recorded for it, newest run first
    local id=$1 base=$CHG_DIR/$1 run t a b c d e rc=0 stuck=0
    local -a last=()
    UNDO_ID=$id
    [[ -d $base ]] || { note "  = nothing is recorded for $id"; return 0; }
    JOURNAL_OFF=1
    while IFS= read -r run; do
        [[ -f $base/$run/journal ]] || continue
        while IFS=$US read -r t a b c d e; do
            case $t in
                D) reverse_file "$a" "$b" "$c" "$d" "$base/$run/$e" || rc=1 ;;
                M) if [[ -e $a ]]; then set_mode "$a" "$b"; set_owner "$a" "$c"; fi ;;
                C)
                    case $a in
                        1) do_cmd "undo: $c" bash -c "$b" || rc=1 ;;
                        2) last+=("$b") ;;
                        0) note "  ⚠ not reversed automatically: $c"; stuck=1 ;;
                    esac ;;
                X) flag "$a" ;;
                P) note "  ℹ packages stay as they are ($a: ${c//=*/}) — see Restore → Packages" ;;
            esac
        done < <(tac "$base/$run/journal")
    done < <(ls -1r "$base")
    for b in "${last[@]}"; do do_cmd "undo: regenerate" bash -c "$b" || rc=1; done
    JOURNAL_OFF=0
    if ((rc == 0 && !DRY_RUN)); then
        mkdir -p "$RUN_DIR/undone" && mv "$base" "$RUN_DIR/undone/$id"
        for a in "${!OVR[@]}"; do [[ $a == "$id:"* ]] && unset "OVR[$a]"; done # your own value goes with it
    fi
    ((stuck)) && note "  ⚠ some steps of $id cannot be reversed by the script; the rest was undone"
    return $rc
}
undo_one() { # index — one step of an undo run (mirrors apply_one)
    local i=$1
    PLAN_FILE=$RUN_DIR/plan/$(printf '%04d' "$i").txt
    : >"$PLAN_FILE"
    note "▶ ${C_ID[i]}  undo: ${C_TITLE[i]}"
    logline "── undo ${C_ID[i]} ${C_TITLE[i]}"
    CUR_ID=${C_ID[i]}
    JOURNAL=""
    local rc
    undo_control "${C_ID[i]}"
    rc=$?
    if ((rc)); then
        grep -q '✘' "$PLAN_FILE" || note "  ✘ the undo reported a failure (exit code $rc)"
        sed -i '1s/^▶/✘/' "$PLAN_FILE"
    elif [[ $(wc -l <"$PLAN_FILE") -le 1 ]]; then
        note "  = nothing to undo: the system no longer has this change"
    fi
    return $rc
}

# ---- packages the script added or removed ------------------------------------------------
# fields: removed|installed  package  version  run-id  control-id  keep|purge|-
pkgdb_drop() { # action package
    [[ -f $F_PKGDB ]] || return 0
    local tmp
    tmp=$(mktemp "$STATE_DIR/.pk.XXXXXX") || return 1
    grep -v "^$1$US$2$US" "$F_PKGDB" >"$tmp"
    mv -f "$tmp" "$F_PKGDB"
}
pkgdb_has() { [[ -f $F_PKGDB ]] && grep -q "^$1$US$2$US" "$F_PKGDB"; }
pkgdb_note() { # install|remove package version control mode
    local act=$1 p=$2
    state_init
    if [[ $act == install ]]; then
        if pkgdb_has removed "$p"; then pkgdb_drop removed "$p"; return 0; fi # back as it was
        pkgdb_has installed "$p" || printf '%s\n' "installed$US$p$US$3$US$RUN_ID$US$4$US-" >>"$F_PKGDB"
    else
        if pkgdb_has installed "$p"; then pkgdb_drop installed "$p"; return 0; fi
        pkgdb_drop removed "$p"
        printf '%s\n' "removed$US$p$US$3$US$RUN_ID$US$4$US$5" >>"$F_PKGDB"
    fi
    chmod 600 "$F_PKGDB"
}
pkg_available() { # package → 0 if apt can install it now
    local c
    c=$(apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/{print $2}')
    [[ -n $c && $c != "(none)" ]]
}
PKG_PROTECT=" sudo openssh-server systemd apparmor " # never offered for removal
# → PK_ACT[] PK_NAME[] PK_VER[] PK_RUN[] PK_CTL[] PK_MODE[] PK_OK[] PK_WHY[]
pkg_list() {
    local act p ver run ctl mode
    PK_ACT=() PK_NAME=() PK_VER=() PK_RUN=() PK_CTL=() PK_MODE=() PK_OK=() PK_WHY=()
    [[ -r $F_PKGDB ]] || return 0
    load_pkgs
    while IFS=$US read -r act p ver run ctl mode; do
        [[ -n $p ]] || continue
        local ok=1 why=""
        if [[ $act == removed ]]; then
            pkg_installed "$p" && continue # someone put it back already
            if ! pkg_available "$p"; then ok=0 why="no longer in your package sources"; fi
            [[ $mode == purge && $ok == 1 ]] && why="was removed permanently: it comes back with default settings"
        else
            pkg_installed "$p" || continue # already gone
            if [[ $PKG_PROTECT == *" $p "* ]]; then ok=0 why="needed to manage this machine"; fi
        fi
        PK_ACT+=("$act") PK_NAME+=("$p") PK_VER+=("$ver") PK_RUN+=("$run") PK_CTL+=("$ctl") PK_MODE+=("$mode") PK_OK+=("$ok") PK_WHY+=("$why")
    done <"$F_PKGDB"
}
# settings that only make sense while a package is installed (besides the ones that installed it)
declare -A PKG_DEP=(
    [ufw]="4.1.*" [auditd]="6.2.*" [aide]="6.3.*" [aide-common]="6.3.*"
    [libpam-pwquality]="5.3.1 5.3.3.2.*" [libpam-google-authenticator]="5.1.2FA"
)
pkg_dep_match() { # package control-id → 0 if that setting depends on the package
    local g
    local -a globs=()
    read -ra globs <<<"${PKG_DEP[$1]:-}"
    for g in "${globs[@]}"; do
        # shellcheck disable=SC2053
        [[ $2 == $g ]] && return 0
    done
    return 1
}
pkg_users() { # package → PU[] ids of changed controls that installed it or depend on it, last one first
    local d j k id g hit
    local -a globs=()
    PU=()
    changed_ids
    for ((k = ${#CHANGED[@]} - 1; k >= 0; k--)); do
        id=${CHANGED[k]} d=$CHG_DIR/${CHANGED[k]} hit=0
        read -ra globs <<<"${PKG_DEP[$1]:-}" # read, not word-splitting: the patterns must not be matched against files
        for g in "${globs[@]}"; do
            # shellcheck disable=SC2053
            [[ $id == $g ]] && hit=1
        done
        if ((!hit)); then
            for j in "$d"/*/journal; do
                if awk -F"$US" -v p="$1" '$1 == "P" && $2 == "install" { n = split($4, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, "="); if (b[1] == p) f = 1 } } END { exit !f }' "$j"; then
                    hit=1
                    break
                fi
            done
        fi
        ((hit)) && PU+=("$id")
    done
    return 0
}
PLAN_SEQ=0
pkg_reinstall() { # package — put back a package the script removed
    PLAN_FILE=$RUN_DIR/plan/$(printf '%04d' $((++PLAN_SEQ))).txt
    : >"$PLAN_FILE"
    note "▶ reinstall $1"
    JOURNAL=""
    unset "PKG[$1]"
    if apt_install "$1"; then
        ((DRY_RUN)) || pkgdb_drop removed "$1"
        return 0
    fi
    sed -i '1s/^▶/✘/' "$PLAN_FILE"
    return 1
}
pkg_uninstall() { # package — remove a package the script installed, after undoing the settings that need it
    local p=$1 id rc=0 q
    local PKG_REMOVAL=purge # a package this script added goes completely, with its configuration
    PLAN_FILE=$RUN_DIR/plan/$(printf '%04d' $((++PLAN_SEQ))).txt
    : >"$PLAN_FILE"
    note "▶ remove $p"
    JOURNAL=""
    pkg_users "$p"
    for id in "${PU[@]}"; do
        note "  ▸ first undoing $id, which uses $p"
        undo_control "$id" || rc=1
    done
    if ((rc)); then
        note "  ✘ a setting that uses $p could not be undone — the package was left installed"
        sed -i '1s/^▶/✘/' "$PLAN_FILE"
        return 1
    fi
    PKG[$p]=1
    if apt_remove "$p"; then
        if ((!DRY_RUN)); then
            pkgdb_drop installed "$p"
            load_pkgs
            while IFS=$US read -r id q _; do # anything apt took out with it is no longer "installed by this script"
                [[ $id == installed && -n $q ]] && ! pkg_installed "$q" && pkgdb_drop installed "$q"
            done < <(cat "$F_PKGDB" 2>/dev/null)
            note "  ℹ libraries that came with $p stay until you run: apt autoremove"
        fi
        return 0
    fi
    sed -i '1s/^▶/✘/' "$PLAN_FILE"
    return 1
}

# ---- restoring from a snapshot -----------------------------------------------------------
touched_paths() { # every path under /etc that any run of this script changed → stdout
    local m
    for m in "$BACKUP_ROOT"/run-*/manifest; do cut -f2 "$m"; done | grep '^/etc/' | sort -u
}
created_by_script() { # path → 0 if a run of this script created the file (it did not exist before that run)
    local m
    for m in "$BACKUP_ROOT"/run-*/manifest; do grep -qxF "0"$'\t'"$1" "$m" && return 0; done
    return 1
}
reload_services() {
    sysctl --system >/dev/null 2>&1
    if /usr/sbin/sshd -t 2>/dev/null; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; fi
    have augenrules && augenrules --load >/dev/null 2>&1
    systemctl try-restart rsyslog 2>/dev/null
    systemctl restart systemd-journald 2>/dev/null
    return 0
}
restore_snapshot() { # file all(0|1) — all=0: only the files this script changed; all=1: the whole of /etc
    local snap=$1 all=$2 list members f n=0 gone=0 stamp grub=$2
    [[ -r $snap ]] || { say "${RED}✘ snapshot not found: $snap${R}"; return 1; }
    list=$(mktemp) members=$(mktemp)
    tar -tzf "$snap" >"$list" 2>/dev/null || { say "${RED}✘ cannot read $snap${R}"; rm -f "$list" "$members"; return 1; }
    say "${BLD}Restoring from ${snap##*/}${R}"
    if ((all)); then
        tar -xzpf "$snap" -C / etc && say "  ${GRN}✔${R} the whole of /etc was put back as it was in the snapshot"
        n=$(grep -c '^etc/' "$list")
    else
        while IFS= read -r f; do
            if grep -qxF "${f#/}" "$list"; then
                printf '%s\n' "${f#/}" >>"$members"
            elif grep -qxF "${f#/}/" "$list"; then
                printf '%s/\n' "${f#/}" >>"$members" # a directory: only its permissions and owner are put back
            elif [[ -e $f ]]; then
                # not in the snapshot: delete it only if this script created it and no package owns it
                if created_by_script "$f" && ! dpkg -S "$f" >/dev/null 2>&1; then
                    rm -f -- "$f" && say "  ${GRN}✔${R} removed  $f (created by this script after the snapshot)" && ((gone++))
                else
                    say "  ${GRY}· kept     $f (not in the snapshot, but it belongs to a package or was not created by this script)${R}"
                fi
            fi
        done < <(touched_paths)
        if [[ -s $members ]]; then
            local tmpd m same=0
            tmpd=$(mktemp -d /tmp/cis-snap.XXXXXX) || { rm -f "$list" "$members"; return 1; }
            tar -xzpf "$snap" -C "$tmpd" --no-recursion -T "$members" 2>/dev/null
            while IFS= read -r m; do
                m=${m%/}
                [[ -e $tmpd/$m || -L $tmpd/$m ]] || continue
                if [[ -d $tmpd/$m && ! -L $tmpd/$m ]]; then
                    [[ -d /$m ]] || continue
                    if [[ $(stat -c '%a %u:%g' "$tmpd/$m") != "$(stat -c '%a %u:%g' "/$m")" ]]; then
                        chown --reference="$tmpd/$m" "/$m" && chmod --reference="$tmpd/$m" "/$m" &&
                            say "  ${GRN}✔${R} restored /$m (permissions)" && ((n++))
                    else ((same++)); fi
                elif [[ -f /$m && ! -L /$m && ! -L $tmpd/$m ]] && cmp -s "$tmpd/$m" "/$m" &&
                    [[ $(stat -c '%a %u:%g' "$tmpd/$m") == "$(stat -c '%a %u:%g' "/$m")" ]]; then
                    ((same++))
                else
                    mkdir -p "/${m%/*}" && cp -a --remove-destination "$tmpd/$m" "/$m.cis-new" && mv -f "/$m.cis-new" "/$m" &&
                        say "  ${GRN}✔${R} restored /$m" && ((n++))
                    [[ $m == etc/default/grub* ]] && grub=1
                fi
            done <"$members"
            rm -rf -- "$tmpd"
            ((same)) && say "  ${GRY}· $same other file(s) this script once changed already match the snapshot${R}"
        fi
    fi
    rm -f "$list" "$members"
    [[ $snap =~ ([0-9]{8}-[0-9]{6})\.tar\.gz$ ]] && stamp=${BASH_REMATCH[1]} && drop_records_from "$stamp"
    say ""
    say "Reloading affected services…"
    reload_services
    ((grub)) && have update-grub && update-grub >/dev/null 2>&1
    say "${GRN}${BLD}Restored $n file(s), removed $gone.${R} Packages are not changed by a snapshot restore."
    say "A reboot is recommended if kernel modules, boot parameters or PAM settings were restored."
    return 0
}

# ---- your own values for selected settings --------------------------------------------------
declare -A OVR=() # "control-id:key" → value
param() { echo "${OVR[$CUR_ID:$1]:-$2}"; } # the value to apply: yours if you set one, else the CIS value
EP_GROUP=() EP_ID=() EP_KEY=() EP_LABEL=() EP_TYPE=() EP_UNIT=() EP_CIS=()
ep() {
    local n=${#EP_ID[@]}
    EP_GROUP[n]=$1 EP_ID[n]=$2 EP_KEY[n]=$3 EP_LABEL[n]=$4 EP_TYPE[n]=$5 EP_UNIT[n]=$6 EP_CIS[n]=$7
}
register_params() {
    ep ssh 5.1.13 logingracetime "Time allowed to log in" int:1:600 seconds "60 or less"
    ep ssh 5.1.16 maxauthtries "Password attempts per connection" int:1:10 "" "4 or fewer"
    ep ssh 5.1.17 maxsessions "Sessions per connection" int:1:100 "" "10 or fewer"
    ep ssh 5.1.18 maxstartups "Waiting logins (start:rate:full)" 'text:^[0-9]{1,4}:[0-9]{1,3}:[0-9]{1,4}$' "" "10:30:60 or lower"
    ep ssh 5.1.7 clientaliveinterval "Idle check every" int:1:3600 seconds "above 0"
    ep ssh 5.1.7 clientalivecountmax "Missed idle checks before disconnect" int:1:20 "" "above 0"
    ep ssh 5.1.20 permitrootlogin "Root login over SSH" choice:no,prohibit-password,yes "" "no"
    ep ssh 5.1.8 disableforwarding "Block SSH forwarding and tunnels" choice:yes,no "" "yes"
    ep pw 5.3.3.2.2 minlen "Minimum password length" int:6:128 characters "14 or more"
    ep pw 5.3.3.2.3 minclass "Kinds of character required (of 4)" int:0:4 "" "3 or more"
    ep pw 5.3.3.2.4 maxrepeat "Longest run of one character (aaa)" int:1:10 "" "3 or fewer"
    ep pw 5.3.3.2.5 maxsequence "Longest sequence (abc, 123)" int:1:10 "" "3 or fewer"
    ep pw 5.3.3.2.1 difok "Characters that must differ from the old password" int:0:32 "" "2 or more"
    ep pw 5.3.3.1 deny "Failed logins before lockout" int:1:20 "" "5 or fewer"
    ep pw 5.3.3.1 unlock_time "Lockout lasts" int:60:86400 seconds "900 or more"
    ep pw 5.3.2.3 remember "Old passwords that cannot be reused" int:1:400 "" "24 or more"
    ep pw 5.4.1.1 pass_max_days "Password expires after" int:1:99999 days "365 or fewer"
    ep pw 5.4.1.2 pass_min_days "Days before a password can be changed again" int:0:365 days "1 or more"
    ep pw 5.4.1.3 pass_warn_age "Warning before expiry" int:0:90 days "7 or more"
    ep pw 5.4.1.5 inactive "Account locks after its password expired" int:0:365 days "45 or fewer"
    ep time 5.4.3.2 tmout "Idle shell is closed after" int:60:86400 seconds "900 or less"
    ep time 5.2.6 timestamp_timeout "sudo remembers your password for" int:0:60 minutes "15 or less"
}
ep_spec() { # param-index → ES_OP ES_WANT ES_DEFAULT ES_FILES (from the control it belongs to)
    local n=$1 spec key op want line dflt files write header specs
    ES_OP="" ES_WANT="" ES_DEFAULT="" ES_FILES=""
    ctl_index "${EP_ID[n]}" || return 1
    case ${C_KIND[CI]} in
        sshd)
            IFS=';' read -ra _sp <<<"${C_ARGS[CI]}"
            for spec in "${_sp[@]}"; do
                IFS='|' read -r key op want line <<<"$spec"
                [[ $key == "${EP_KEY[n]}" ]] && ES_OP=$op ES_WANT=$want
            done ;;
        kv)
            IFS='^' read -r files write header specs <<<"${C_ARGS[CI]}"
            ES_FILES=$files
            IFS=';' read -ra _sp <<<"$specs"
            for spec in "${_sp[@]}"; do
                IFS='|' read -r key op want line dflt <<<"$spec"
                [[ ${key,,} == "${EP_KEY[n]}" ]] && ES_OP=$op ES_WANT=$want ES_DEFAULT=$dflt
            done ;;
        fn)
            case ${EP_KEY[n]} in
                tmout) ES_OP=le ES_WANT=900 ;; timestamp_timeout) ES_OP=le ES_WANT=15 ;;
                remember) ES_OP=ge ES_WANT=24 ;; inactive) ES_OP=le ES_WANT=45 ;;
            esac ;;
    esac
    return 0
}
tmout_now() { grep -hoE '^[[:space:]]*([^#]*;[[:space:]]*)?TMOUT=[0-9]+' /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc 2>/dev/null | grep -oE '[0-9]+$' | tail -n 1; }
sudo_timeout_now() { sudo_grep 'timestamp_timeout\s*=' | grep -oE 'timestamp_timeout\s*=\s*-?[0-9]+' | tail -n 1 | grep -oE -- '-?[0-9]+$'; }
remember_now() { grep -E '^\s*password\s+\S+\s+pam_pwhistory\.so' /etc/pam.d/common-password 2>/dev/null | grep -oE 'remember=[0-9]+' | cut -d= -f2; }
inactive_now() { useradd -D 2>/dev/null | awk -F= '/^INACTIVE/{print $2}'; }
ep_current() { # param-index → EPV (the value in force now), EPN (note such as "default")
    local n=$1
    EPV="" EPN=""
    ep_spec "$n" || return 1
    case ${C_KIND[CI]} in
        sshd)
            EPV=${SSHD[${EP_KEY[n]}]:-}
            [[ $EPV == without-password ]] && EPV=prohibit-password ;;
        kv)
            # shellcheck disable=SC2086
            kv_effective "${EP_KEY[n]}" $ES_FILES
            if ((KV_SET)); then EPV=$KV_VAL; else EPV=$ES_DEFAULT EPN="system default"; fi ;;
        fn)
            case ${EP_KEY[n]} in
                tmout) EPV=$(tmout_now); [[ -n $EPV ]] || EPV="none" ;;
                timestamp_timeout) EPV=$(sudo_timeout_now); [[ -n $EPV ]] || { EPV=15; EPN="system default"; } ;;
                remember) EPV=$(remember_now); [[ -n $EPV ]] || EPV="none" ;;
                inactive) EPV=$(inactive_now); [[ $EPV == -1 || -z $EPV ]] && EPV="never" ;;
            esac ;;
    esac
    return 0
}
ep_valid() { # param-index value → 0 if it is an allowed value (EPM says why not)
    local t=${EP_TYPE[$1]} v=$2 min max
    EPM=""
    case $t in
        int:*)
            IFS=: read -r _ min max <<<"$t"
            [[ $v =~ ^[0-9]{1,6}$ ]] && ((v >= min && v <= max)) && return 0
            EPM="Enter a whole number from $min to $max" ;;
        choice:*)
            [[ ",${t#choice:}," == *",$v,"* ]] && return 0
            EPM="Choose one of: ${t#choice:}" ;;
        text:*)
            [[ $v =~ ${t#text:} ]] && return 0
            EPM="That is not in the expected form" ;;
    esac
    return 1
}
ep_cis_ok() { # param-index value → 0 if the value satisfies the CIS check
    local n=$1 v=${2,,}
    ep_spec "$n" || return 0
    case ${C_KIND[CI]} in
        sshd)
            local old=${SSHD[${EP_KEY[n]}]:-} rc
            SSHD[${EP_KEY[n]}]=$v
            sshd_check "${EP_KEY[n]}" "$ES_OP" "$ES_WANT"
            rc=$?
            SSHD[${EP_KEY[n]}]=$old
            return $rc ;;
        *) kv_check "$ES_OP" "$ES_WANT" "$v" ;;
    esac
}
ovr_set() { # "id:key=value" → 0 if accepted
    local a=$1 id key v n
    [[ $a =~ ^([0-9A-Za-z.]+):([a-z_]+)=(.+)$ ]] || return 1
    id=${BASH_REMATCH[1]} key=${BASH_REMATCH[2]} v=${BASH_REMATCH[3]}
    for n in "${!EP_ID[@]}"; do
        if [[ ${EP_ID[n]} == "$id" && ${EP_KEY[n]} == "$key" ]]; then
            ep_valid "$n" "$v" || return 1
            OVR[$id:$key]=$v
            return 0
        fi
    done
    return 1
}

# ---- text listings (command line) ---------------------------------------------------------
cli_history() {
    local id kind prof ok err b a ver snap sum
    [[ -r $F_HISTORY ]] || { say "No previous runs on this machine."; return 0; }
    printf '%s%-17s %-9s %-22s %-11s %-11s %s%s\n' "$BLD" "RUN ID" "KIND" "PROFILE" "CHANGES" "SCORE" "WHAT" "$R"
    local chg score
    while IFS=$US read -r id kind prof ok err b a ver snap sum; do
        chg="$ok ok" score="$b%→$a%"
        ((err)) && chg+=", $err ✘"
        [[ $kind == restore ]] && chg="—" score="—"
        [[ $kind == package ]] && score="—"
        fit "$chg" 11
        chg=$FIT
        fit "$score" 11
        score=$FIT
        fit "$sum" 60
        printf '%-17s %-9s %-22s %s %s %s\n' "$id" "$kind" "$(profile_name "$prof")" "$chg" "$score" "$FIT"
    done <"$F_HISTORY"
    say ""
    say "Undo a whole run:      sudo ./$SCRIPT_NAME --restore RUN_ID"
    list_snapshots
    ((${#SNAPS[@]})) && say "Snapshots of /etc:     ${#SNAPS[@]} in $SNAP_DIR (restore with --restore-snapshot FILE)"
    return 0
}
cli_list_changes() {
    local id n=0 k mark
    changed_ids
    say "${BLD}Settings this script changed${R} (undo one with --undo ID)"
    for id in "${CHANGED[@]}"; do
        ctl_index "$id" || continue
        change_info "$id"
        stamp_h "$CH_WHEN"
        case $CH_UNDOABLE in 1) mark="${GRN}can be undone${R}" ;; 2) mark="${YEL}partly: $CH_STUCK step(s) not reversible${R}" ;; *) mark="${GRY}cannot be undone automatically${R}" ;; esac
        fit "${C_TITLE[CI]}" 46
        printf '  %-10s %s  %-18s %s\n' "$id" "$FIT" "$SH" "$mark"
        ((n++))
    done
    ((n)) || say "  none recorded"
    for k in "${!OVR[@]}"; do say "  ${CYN}your own value${R}  $k = ${OVR[$k]}"; done
    say ""
    say "${BLD}Packages${R}"
    pkg_list
    ((${#PK_NAME[@]})) || say "  none added or removed by this script"
    ((${#PK_NAME[@]})) && say "  ${GRY}put back with --reinstall-package NAME · remove with --remove-package NAME${R}"
    for k in "${!PK_NAME[@]}"; do
        if [[ ${PK_ACT[k]} == removed ]]; then
            if ((PK_OK[k])); then
                mark="${GRN}can be reinstalled${R}"
                if [[ ${PK_MODE[k]} == purge ]]; then mark+="  ${GRY}(was removed permanently: comes back with default settings)${R}"
                else mark+="  ${GRY}(configuration and data were kept)${R}"; fi
            else mark="${GRY}cannot be reinstalled: ${PK_WHY[k]}${R}"; fi
            printf '  removed    %-28s %-22s %s\n' "${PK_NAME[k]}" "${PK_VER[k]}" "$mark"
        else
            if ((PK_OK[k])); then mark="${GRN}can be removed${R}  ${GRY}(added by ${PK_CTL[k]})${R}"; else mark="${GRY}kept: ${PK_WHY[k]}${R}"; fi
            printf '  installed  %-28s %-22s %s\n' "${PK_NAME[k]}" "${PK_VER[k]}" "$mark"
        fi
    done
    return 0
}

# =================================================================================
#  Engine
# =================================================================================
NCTL=0
REBOOT_NEEDED=0
SCORE=0 SCORE_BEFORE=-1
CNT_PASS=0 CNT_FAIL=0 CNT_MAN=0 CNT_NA=0 CNT_PEND=0
DISK_LOW=()

ra_in_use() { # → RA_DEV: an interface whose kernel accepts router advertisements and has a default route from one
    local d dev
    RA_DEV=""
    have ip || return 1
    while read -r d; do
        [[ $d == *" proto ra"* ]] || continue
        dev=$(sed -n 's/.* dev \([^ ]*\).*/\1/p' <<<"$d")
        [[ -n $dev && -r /proc/sys/net/ipv6/conf/$dev/accept_ra ]] || continue
        if (($(<"/proc/sys/net/ipv6/conf/$dev/accept_ra") > 0)); then RA_DEV=$dev; return 0; fi
    done < <(timeout 5 ip -6 route show default 2>/dev/null)
    return 1
}
audit_one() {
    local i=$1 rc
    DETAIL="" INUSE=0 CUSTOM=0
    CUR_ID=${C_ID[i]}
    case ${C_KIND[i]} in
        fn)
            if declare -F "audit_x_${C_ARGS[i]}" >/dev/null; then "audit_x_${C_ARGS[i]}"; rc=$?; else DETAIL="no automated check"; rc=2; fi ;;
        arule) audit_arule "${C_ARGS[i]}"; rc=$? ;;
        *) "audit_${C_KIND[i]}" "${C_ARGS[i]}"; rc=$? ;;
    esac
    # forwarding enabled usually means a container host / router on purpose
    [[ ${C_ID[i]} == 3.3.1 && $rc == 1 ]] && INUSE=1
    # this host gets its IPv6 default route from router advertisements: switching them off would cut IPv6
    if [[ ${C_ID[i]} == 3.3.11 && $rc == 1 ]] && ra_in_use; then
        INUSE=1
        DETAIL+=" — in use: the IPv6 default route on $RA_DEV comes from a router advertisement"
    fi
    # you chose to rotate audit logs: the CIS "keep all" control is left alone
    if [[ ${C_ID[i]} == 6.2.2.1 && $rc == 1 && $AUDIT_LOG_POLICY == rotate ]]; then
        INUSE=1
        DETAIL+=" — your Log rotation setting rotates audit logs instead"
    fi
    case $rc in
        0) C_STATUS[i]=pass ;; 1) C_STATUS[i]=fail ;; 3) C_STATUS[i]=na ;; 4) C_STATUS[i]=pend ;; *) C_STATUS[i]=manual ;;
    esac
    C_DETAIL[i]=$DETAIL
    C_INUSE[i]=$INUSE
    C_CUSTOM[i]=$CUSTOM # failing only because of a value you chose: never pre-selected
}

prepare_facts() {
    load_caches
    fact_step "audit rules"
    load_audit_facts
    fact_step "filesystem scan"
    fs_scan_start
}

compute_score() {
    local i
    CNT_PASS=0 CNT_FAIL=0 CNT_MAN=0 CNT_NA=0 CNT_PEND=0
    for ((i = 0; i < NCTL; i++)); do
        is_extra "$i" && continue
        in_profile "$i" || continue
        case ${C_STATUS[i]} in
            pass) ((CNT_PASS++)) ;; fail) ((CNT_FAIL++)) ;; manual) ((CNT_MAN++)) ;; na) ((CNT_NA++)) ;; pend) ((CNT_PEND++)) ;;
        esac
    done
    # partitions that are too small or nearly full (shown permanently in Mission Control)
    DISK_LOW=()
    for ((i = 0; i < NCTL; i++)); do
        [[ ${C_KIND[i]} == disk && ${C_STATUS[i]} == fail ]] && DISK_LOW+=("${C_ARGS[i]}")
    done
    local t=$((CNT_PASS + CNT_FAIL + CNT_PEND))
    if ((t)); then SCORE=$(((CNT_PASS + CNT_PEND) * 100 / t)); else SCORE=0; fi
}

default_select() {
    local i
    for ((i = 0; i < NCTL; i++)); do
        C_SEL[i]=0
        [[ ${C_STATUS[i]} == fail ]] || continue
        selectable "$i" || continue
        if is_extra "$i"; then
            [[ ${C_ID[i]} == X.1 ]] && C_SEL[i]=1 # undoing risky v1 settings is always proposed
            continue
        fi
        in_profile "$i" || continue
        [[ -n ${C_RISK[i]} && ${C_INUSE[i]} == 1 ]] && continue
        ((C_CUSTOM[i])) && continue
        C_SEL[i]=1
    done
}

select_from_arg() { # CONTROLS_ARG → C_SEL
    local i tok
    case ${CONTROLS_ARG:-failing} in
        failing) default_select; return ;;
        all)
            for ((i = 0; i < NCTL; i++)); do
                C_SEL[i]=0
                ! is_extra "$i" && [[ ${C_STATUS[i]} == fail ]] && in_profile "$i" && selectable "$i" && C_SEL[i]=1
            done
            return ;;
    esac
    IFS=',' read -ra _toks <<<"$CONTROLS_ARG"
    for ((i = 0; i < NCTL; i++)); do
        C_SEL[i]=0
        for tok in "${_toks[@]}"; do
            # a section number selects its CIS controls; an extra inside a CIS section needs its exact ID
            if [[ ${C_ID[i]} == "$tok" ]] || { [[ ${C_ID[i]} == "$tok".* ]] && { [[ ${C_SEC[i]} == X ]] || ! is_extra "$i"; }; }; then
                [[ ${C_STATUS[i]} != pass ]] && selectable "$i" && C_SEL[i]=1
            fi
        done
    done
}

selected_in_order() { # → SEL_ORDER (by phase, then registry order)
    local i
    SEL_ORDER=()
    mapfile -t SEL_ORDER < <(for ((i = 0; i < NCTL; i++)); do ((C_SEL[i])) && printf '%d %04d\n' "${C_PHASE[i]}" "$i"; done | sort -n | awk '{print $2+0}')
}
count_selected() { local i n=0; for ((i = 0; i < NCTL; i++)); do ((C_SEL[i])) && ((n++)); done; NSEL=$n; }

apply_one() {
    local i=$1
    PLAN_FILE=$RUN_DIR/plan/$(printf '%04d' "$i").txt
    : >"$PLAN_FILE"
    note "▶ ${C_ID[i]}  ${C_TITLE[i]}"
    logline "── ${C_ID[i]} ${C_TITLE[i]}"
    CUR_ID=${C_ID[i]}
    JOURNAL=""
    if ((!DRY_RUN)); then
        mkdir -p "$RUN_DIR/journal"
        JOURNAL=$RUN_DIR/journal/${C_ID[i]}.j # what this control changes, so it can be undone on its own
    fi
    local rc
    case ${C_KIND[i]} in
        fn) "apply_x_${C_ARGS[i]}"; rc=$? ;;
        arule) apply_arule "${C_ARGS[i]}"; rc=$? ;;
        *) "apply_${C_KIND[i]}" "${C_ARGS[i]}"; rc=$? ;;
    esac
    if ((rc)); then
        # A failed step must always say why, and its heading is marked so it stands out in the plan.
        grep -q '✘' "$PLAN_FILE" || note "  ✘ this step reported a failure (exit code $rc) without giving a reason"
        sed -i '1s/^▶/✘/' "$PLAN_FILE"
    elif [[ $(wc -l <"$PLAN_FILE") -le 1 ]]; then
        note "  = already compliant, nothing to change"
    fi
    return $rc
}

restore_from_run() { # path — roll a single file back to its state before this run
    local f=$1
    if [[ -e $RUN_DIR/files$f ]]; then cp -a "$RUN_DIR/files$f" "$f"
    elif grep -qxP "0\t\Q$f\E" "$RUN_DIR/manifest" 2>/dev/null; then rm -f "$f"; fi
}

finalize_run() {
    PLAN_FILE=$RUN_DIR/plan/9999.txt
    : >"$PLAN_FILE"
    JOURNAL=""
    note "▶ Activate changes"
    ((DRY_RUN)) || write_file "$F_SETTINGS" "$(settings_text)" 0600
    if flagged initramfs && have update-initramfs; then do_cmd "rebuild initramfs" update-initramfs -u; REBOOT_NEEDED=1; fi
    if flagged grub && have update-grub; then
        do_cmd "regenerate GRUB config" update-grub
        [[ -f /boot/grub/grub.cfg ]] && set_mode /boot/grub/grub.cfg 0600
        REBOOT_NEEDED=1
    fi
    if flagged sshd; then
        if ((DRY_RUN)); then
            note "  ▸ would validate with 'sshd -t' and reload ssh (rolled back automatically if invalid)"
        elif /usr/sbin/sshd -t >>"$RUN_LOG" 2>&1; then
            local u
            for u in ssh.service sshd.service; do
                systemctl is-active --quiet "$u" 2>/dev/null && { do_cmd "reload $u" systemctl reload "$u"; break; }
            done
        else
            note "  ✘ sshd -t rejected the new configuration — rolled back, ssh untouched"
            restore_from_run "$F_SSHD"
            restore_from_run /etc/ssh/sshd_config
            logline "sshd -t failed; SSH config restored"
        fi
    fi
    if flagged auditd && have augenrules; then
        do_cmd "load audit rules" augenrules --load
        have auditctl && auditctl -s 2>/dev/null | grep -q 'enabled 2' && { note "  ℹ audit rules are immutable — new rules load at next boot"; REBOOT_NEEDED=1; }
        do_cmd "reload auditd configuration" sh -c 'auditctl --signal reload 2>/dev/null || service auditd reload'
    fi
    flagged journald && do_cmd "restart journald" systemctl restart systemd-journald
    if flagged rsyslog; then
        if have_systemd; then
            if pkg_installed rsyslog || ((DRY_RUN)); then
                do_cmd "enable rsyslog" systemctl enable rsyslog
                do_cmd "restart rsyslog" systemctl restart rsyslog
            fi
        else
            note "  ⚠ systemd is not running here — restart rsyslog yourself to pick up the change"
        fi
    fi
    flagged sshd || flagged auditd || flagged journald || flagged rsyslog || flagged grub || flagged initramfs || note "  = nothing to reload"
    ((REBOOT_NEEDED)) && note "  ↻ reboot required to finish (kernel modules / boot parameters)"
    return 0
}

# ---------------------------------------------------------------- text mode ----
status_badge() { # status → SB (coloured, 8 cols)
    case $1 in
        pass) SB="${GRN}✔ PASS  ${R}" ;; fail) SB="${RED}✘ FAIL  ${R}" ;; manual) SB="${YEL}◆ REVIEW${R}" ;;
        na) SB="${GRY}○ N/A   ${R}" ;; pend) SB="${CYN}↻ REBOOT${R}" ;; *) SB="${GRY}· ?     ${R}" ;;
    esac
}
text_gauge() { # pct width
    local p=$1 w=$2 f a b col=$RED
    f=$((p * w / 100))
    ((p >= 50)) && col=$YEL
    ((p >= 80)) && col=$GRN
    printf -v a '%*s' "$f" ''
    printf -v b '%*s' $((w - f)) ''
    printf '%s%s%s%s%s' "$col" "${a// /█}" "$GRY" "${b// /░}" "$R"
}
text_header() {
    local p="Level $PROFILE_LVL · $([[ $PROFILE_TYPE == S ]] && echo Server || echo Workstation)"
    say ""
    say "${MAG}${BLD}  ◢◤ AUREUM CIS HARDENING v$APP_VERSION${R}  ${GRY}$1${R}"
    say "  ${GRY}host${R} $HOSTNAME  ${GRY}os${R} $OS_NAME  ${GRY}platform${R} $VIRT"
    say "  ${GRY}benchmark${R} $BENCHMARK  ${GRY}profile${R} $p"
    if last_apply; then # this script has changed this machine before
        stamp_h "$LA_ID"
        say "  ${GRY}last run${R} $SH · $(profile_name "$LA_PROFILE") · $LA_OK applied · score $LA_BEFORE% → $LA_AFTER%  ${GRY}(--list-runs, --list-changes)${R}"
    fi
    say ""
}
print_audit_report() {
    local i s cur="" lv
    text_header "read-only audit"
    for ((i = 0; i < NCTL; i++)); do
        s=${C_SEC[i]}
        is_extra "$i" || in_profile "$i" || continue
        if [[ $s != "$cur" ]]; then
            cur=$s
            say ""
            if [[ -n $R ]]; then say "  ${E}38;5;${S_COLOR[$s]}m${BLD}██ $s  ${S_TITLE[$s]}${R}"; else say "  ██ $s  ${S_TITLE[$s]}"; fi
        fi
        status_badge "${C_STATUS[i]}"
        lvl_of "$i"
        lv="L$LV"
        is_extra "$i" && lv="+ "
        fit "${C_TITLE[i]}" 56
        printf '  %s  %-10s %s %s%s%s\n' "$SB" "${C_ID[i]}" "$FIT" "$GRY" "$lv" "$R"
        # passing checks stay on one line, except extras inside a CIS section: their detail is the information
        if [[ -n ${C_DETAIL[i]} ]] && { [[ ${C_STATUS[i]} != pass ]] || { is_extra "$i" && [[ $s != X ]]; }; }; then
            local dl lead="↳"
            wrap "${C_DETAIL[i]}" 104
            for dl in "${WRAP[@]:0:4}"; do
                printf '             %s%s %s%s\n' "$GRY" "$lead" "$dl" "$R"
                lead=" "
            done
        fi
    done
    compute_score
    say ""
    say "  ${BLD}SCORE${R}  $(text_gauge "$SCORE" 40) ${BLD}$SCORE%${R}   ${GRN}✔ $CNT_PASS${R}  ${RED}✘ $CNT_FAIL${R}  ${YEL}◆ $CNT_MAN review${R}  ${CYN}↻ $CNT_PEND reboot${R}  ${GRY}○ $CNT_NA n/a${R}"
    say "  ${GRY}Score = passing ÷ automatable checks in your profile (Extras excluded). Not a CIS-CAT certification.${R}"
    local dn=0 dw=0
    for ((i = 0; i < NCTL; i++)); do
        [[ ${C_KIND[i]} == disk ]] || continue
        [[ ${C_STATUS[i]} == fail ]] && ((dn++))
        [[ ${C_STATUS[i]} == manual ]] && ((dw++))
    done
    if ((dn + dw)); then
        say ""
        say "  ${YEL}${BLD}⚠ DISK SPACE${R}  ${RED}$dn too small or nearly full${R} · ${YEL}$dw on the small side${R}"
        for ((i = 0; i < NCTL; i++)); do
            [[ ${C_KIND[i]} == disk && ${C_STATUS[i]} == @(fail|manual) ]] || continue
            status_badge "${C_STATUS[i]}"
            printf '  %s  %-16s %s\n' "$SB" "${C_ARGS[i]}" "${C_DETAIL[i]}"
        done
        say "  ${GRY}Logs, audit records and caches grow under /var. Keep fewer of them with control 6.4.8, or grow the partition.${R}"
    fi
    say ""
}
colorize_plan() {
    sed -e "s/^▶.*/${BLD}${CYN}&${R}/" -e "s/^══.*/${BLD}${MAG}&${R}/" -e "s/^✘ .*/${BLD}&${R}/" \
        -e "s/^\(      +.*\)/${GRN}\1${R}/" -e "s/^\(      -.*\)/${RED}\1${R}/" \
        -e "s/^\(.*✘.*\)/${RED}\1${R}/" -e "s/^\(.*⚠.*\)/${YEL}\1${R}/" -e "s/^\(  = .*\)/${GRY}\1${R}/"
}
PLAN_PROBLEMS=0
combined_plan() { # the whole plan/report; controls that failed are listed first, with the reason
    local files=("$RUN_DIR"/plan/*.txt) f first bad=()
    PLAN_PROBLEMS=0
    ((${#files[@]})) || return 0
    for f in "${files[@]}"; do
        IFS= read -r first <"$f"
        [[ $first == "✘ "* ]] && bad+=("$f")
    done
    PLAN_PROBLEMS=${#bad[@]}
    if ((${#bad[@]})); then
        echo "══ PROBLEMS (${#bad[@]}) · these controls could not be completed ══"
        for f in "${bad[@]}"; do
            head -n 1 "$f"
            grep -E '^ +(✘|⚠)' "$f" | sed -E 's/^ +/    /'
        done
        echo
        echo "══ DETAILS · every control in the order it runs ══"
    fi
    cat "${files[@]}" | awk 'NR>1 && /^(▶|✘) / {print ""} {print}'
}

cli_scan() {
    # stdin is /dev/null for every check so no tool can ever wait on the terminal
    prepare_facts </dev/null
    local i
    for ((i = 0; i < NCTL; i++)); do audit_one "$i" </dev/null; done
    compute_score
}

cli_audit() {
    cli_scan
    print_audit_report
    [[ -n $REPORT_FILE ]] && NO_COLOR=1 setup_colors && print_audit_report >"$REPORT_FILE" && setup_colors
    ((CNT_FAIL == 0)) && return 0
    return 3
}

cli_dry_run() {
    cli_scan
    select_from_arg
    count_selected
    new_run
    text_header "dry run — nothing will be changed"
    ((NSEL)) || { say "  Nothing selected: every chosen control already passes."; return 0; }
    selected_in_order
    local i
    for i in "${SEL_ORDER[@]}"; do apply_one "$i"; done
    finalize_run
    combined_plan >"$RUN_DIR/report.txt" # not through a pipe: it sets PLAN_PROBLEMS
    colorize_plan <"$RUN_DIR/report.txt"
    say ""
    say "  ${BLD}$((NSEL - PLAN_PROBLEMS)) control(s) would be applied.${R} Run with ${CYN}--apply${R} (same options) to make these changes."
    ((PLAN_PROBLEMS)) && say "  ${RED}${BLD}$PLAN_PROBLEMS control(s) have problems${R} — they are listed first, under PROBLEMS, with the reason."
    space_preflight
    if ((${#SPACE_WARN[@]})); then
        local w
        say "  ${RED}${BLD}Disk space:${R}"
        for w in "${SPACE_WARN[@]}"; do say "    ${RED}⚠${R} $w"; done
    fi
    [[ -n $REPORT_FILE ]] && cp "$RUN_DIR/report.txt" "$REPORT_FILE"
    rm -rf "$RUN_DIR"
    return 3
}

apply_guard() {
    if ((!OS_SUPPORTED && !FORCE)); then die "unsupported OS ($OS_NAME). Use --audit, or --force at your own risk."; fi
    if in_container && ((!FORCE)); then die "this looks like a container ($VIRT). Harden the host instead, or use --force."; fi
}

# Lynis writes a fresh log and report for each audit. Keep both phases together
# under the current Apply run, including diagnostics for an incomplete scan.
lynis_binary() {
    local path
    for path in /usr/sbin/lynis /usr/bin/lynis; do
        if [[ -x $path ]]; then printf '%s\n' "$path"; return 0; fi
    done
    return 1
}

lynis_collect() (
    umask 077
    local phase=$1 dir=$2 bin rc=0
    if ! bin=$(lynis_binary); then
        printf 'Installing the Lynis audit tool before the %s scan.\n' "$phase" >"$dir/setup.txt"
        ctl_index X.6 && (umask 022; apply_one "$CI") && bin=$(lynis_binary) || {
            echo "Lynis installation failed. See $RUN_LOG." >&2
            return 1
        }
    fi
    cd / || return 1
    LC_ALL=C "$bin" audit system --quick --no-colors --log-file "$dir/lynis.log" \
        --report-file "$dir/report.dat" </dev/null || rc=$?
    # A configured error-on-warnings policy returns 78 even for a complete audit.
    ((rc == 0 || rc == 78)) || { echo "Lynis exited with status $rc." >&2; return 1; }
    LC_ALL=C awk -F= '
        $1 == "lynis_version" && $2 ~ /^[0-9][0-9A-Za-z.+~-]*$/ {version=$2}
        $1 == "hardening_index" && $2 ~ /^[0-9]+$/ && $2+0 <= 100 {index_value=$2; score_seen=1}
        $1 == "lynis_tests_done" && $2 ~ /^[0-9]+$/ && $2+0 > 0 {tests=$2}
        $1 == "report_datetime_end" && length($2) {ended=1}
        /^warning\[\]=/ {warnings++}
        /^suggestion\[\]=/ {suggestions++}
        END {
            if (!(version && score_seen && tests && ended)) exit 1
            print version, index_value, tests, warnings+0, suggestions+0
        }' "$dir/report.dat" >"$dir/metrics.tmp" || return 1
    # Report values may include terminal escapes or host-controlled strings.
    LC_ALL=C awk -F'|' '/^(warning|suggestion)\[\]=/ {
        type = ($0 ~ /^warning/) ? "Warning" : "Suggestion"
        sub(/^[^=]*=/, "", $1)
        line = type " " $1 "  " $2
        if ($3 != "" && $3 != "-") line = line " (" $3 ")"
        gsub(/[^ -~]/, "?", line)
        print line
    }' "$dir/report.dat" | LC_ALL=C sort -u >"$dir/findings.txt" || return 1
    mv "$dir/metrics.tmp" "$dir/metrics"
)

lynis_summary() {
    local phase dir v index_value tests warnings suggestions
    printf 'Lynis system audit\n\n%-8s %-10s %8s %8s %9s %12s\n' Phase Version Index Tests Warnings Suggestions
    for phase in before after; do
        dir=$lynis_dir/$phase
        if [[ -s $dir/metrics ]]; then
            read -r v index_value tests warnings suggestions <"$dir/metrics"
            printf '%-8s %-10s %8s %8s %9s %12s\n' "$phase" "$v" "$index_value" "$tests" "$warnings" "$suggestions"
        elif [[ -d $dir ]]; then
            printf '%-8s Incomplete. See %s/console.log\n' "$phase" "$dir"
        else
            printf '%-8s No scan recorded\n' "$phase"
        fi
    done
    for phase in before after; do
        [[ -f $lynis_dir/$phase/setup.txt ]] && cat "$lynis_dir/$phase/setup.txt"
    done
    if [[ -s $lynis_dir/before/metrics && -s $lynis_dir/after/metrics ]]; then
        printf '\nOnly reported before\n'
        LC_ALL=C comm -23 "$lynis_dir/before/findings.txt" "$lynis_dir/after/findings.txt"
        printf '\nOnly reported after\n'
        LC_ALL=C comm -13 "$lynis_dir/before/findings.txt" "$lynis_dir/after/findings.txt"
    fi
    for phase in after before; do
        [[ -s $lynis_dir/$phase/metrics ]] || continue
        printf '\nFindings from the %s scan\n' "$phase"
        cat "$lynis_dir/$phase/findings.txt"
        break
    done
    printf '\nFull reports and logs: %s\n' "$lynis_dir"
}

lynis_offer() {
    local phase=$1 ui=$2 answer message="Run a Lynis system audit $1 hardening?" dir
    [[ $LYNIS_MODE == skip ]] && return 0
    lynis_binary >/dev/null || message+=" This also installs the Lynis package from your configured APT repositories."
    if [[ $LYNIS_MODE == ask ]]; then
        if [[ $ui == tui ]]; then
            dialog "Lynis · $phase hardening" 117 "$message" "Skip|Run audit" 0
            ((DLG == 1)) || return 0
        else
            ((!ASSUME_YES)) && [[ -t 0 ]] || return 0
            read -rp "  $message [y/N] " answer && [[ $answer == [yY]* ]] || return 0
        fi
    fi
    if [[ -z $lynis_dir ]]; then lynis_dir=$(mktemp -d "$RUN_DIR/lynis.XXXXXX"); fi
    dir=$lynis_dir/$phase
    if [[ -z $lynis_dir ]] || ! mkdir -m 700 "$dir"; then
        if [[ $ui == tui ]]; then dialog "Lynis" 203 "Cannot create a private audit directory in $RUN_DIR." "OK"
        else say "  Cannot save the Lynis audit in $RUN_DIR."; fi
        return 0
    fi
    if [[ $ui == tui ]]; then
        RUN_PHASE_TXT="Lynis system audit · $phase hardening …"
        lynis_collect "$phase" "$dir" >"$dir/console.log" 2>&1 &
        run_wait $!
    else
        say "  Running Lynis ($phase hardening)…"
        lynis_collect "$phase" "$dir" >"$dir/console.log" 2>&1
    fi
    load_pkgs
    lynis_summary >"$lynis_dir/summary.txt"
    if [[ $ui == tui ]]; then viewer "Lynis · $phase hardening" "$lynis_dir/summary.txt"
    else cat "$lynis_dir/summary.txt"; fi
    return 0
}

cli_apply() {
    local lynis_dir=""
    apply_guard
    cli_scan
    select_from_arg
    count_selected
    ((NSEL)) || { say "Nothing to do: every selected control already passes."; return 0; }
    local before=$SCORE i cnt=0 risky=()
    for ((i = 0; i < NCTL; i++)); do ((C_SEL[i])) && [[ -n ${C_RISK[i]} ]] && risky+=("${C_ID[i]} ${C_TITLE[i]} — ${C_RISK[i]}"); done
    text_header "apply"
    say "  ${BLD}$NSEL control(s) selected.${R}"
    local w
    if ((${#risky[@]})); then
        say "  ${YEL}Review these first:${R}"
        for w in "${risky[@]}"; do say "    ${YEL}⚠${R} $w"; done
    fi
    [[ -n ${SSH_CONNECTION:-} ]] && say "  ${YEL}You are connected over SSH — keep this session open until you have tested a new login.${R}"
    removal_list
    if [[ -n $REMOVALS ]]; then
        if [[ $PKG_REMOVAL == purge ]]; then say "  ${YEL}Packages removed permanently (configuration and data deleted):${R} $REMOVALS"
        else say "  Packages removed, configuration and data kept (change with --package-removal purge): $REMOVALS"; fi
    fi
    space_preflight
    if ((${#SPACE_WARN[@]})); then
        say "  ${RED}${BLD}Disk space:${R}"
        for w in "${SPACE_WARN[@]}"; do say "    ${RED}⚠${R} $w"; done
    fi
    if ((!ASSUME_YES)); then
        read -rp "  Proceed? [y/N] " ans
        [[ $ans == [yY]* ]] || { say "  Cancelled."; return 1; }
    fi
    new_run
    local ok=0 bad=0
    if take_snapshot; then say "  Snapshot of /etc saved: ${CYN}$SNAPSHOT${R}"
    else say "  ${YEL}⚠ could not save a snapshot of /etc in $SNAP_DIR — each changed file is still backed up${R}"; fi
    lynis_offer before cli
    selected_in_order
    for i in "${SEL_ORDER[@]}"; do
        ((cnt++))
        fit "${C_TITLE[i]}" 55
        printf '  [%3d/%d] %-10s %s ' "$cnt" "$NSEL" "${C_ID[i]}" "$FIT"
        if apply_one "$i"; then say "${GRN}✔${R}"; ((ok++)); else say "${RED}✘${R}"; ((bad++)); fi
        load_pkgs
    done
    printf '  %-74s ' "Activating changes (initramfs, GRUB, sshd, auditd)…"
    finalize_run && say "${GRN}✔${R}"
    lynis_offer after cli
    commit_journals
    combined_plan >"$RUN_DIR/report.txt"
    [[ -n $lynis_dir ]] && printf '\nLynis results: %s/summary.txt\n' "$lynis_dir" >>"$RUN_DIR/report.txt"
    cli_scan
    history_add apply "$ok" "$bad" "$before" "$SCORE" "$NSEL control(s)"
    say ""
    if ((PLAN_PROBLEMS)); then
        say "  ${RED}${BLD}$PLAN_PROBLEMS control(s) had problems:${R}"
        sed -n '2,/^$/p' "$RUN_DIR/report.txt" | sed 's/^/  /' | colorize_plan
    fi
    say "  ${BLD}Score${R} $before% → ${BLD}$SCORE%${R}   ${GRN}✔ $CNT_PASS${R} ${RED}✘ $CNT_FAIL${R}"
    say "  Run ID   ${CYN}$RUN_ID${R}   report: $RUN_DIR/report.txt"
    say "  Undo     whole run: sudo ./$SCRIPT_NAME --restore $RUN_ID   ·   one setting: --undo ID   ·   see --list-changes"
    ((REBOOT_NEEDED)) && say "  ${YEL}↻ Reboot to finish (kernel modules / boot parameters).${R}"
    return 0
}

removal_list() { # → REMOVALS: installed packages the current selection would remove
    local i p out=()
    REMOVALS=""
    for ((i = 0; i < NCTL; i++)); do
        ((C_SEL[i])) && [[ ${C_KIND[i]} == pkg_absent ]] || continue
        for p in ${C_ARGS[i]%%|*}; do pkg_installed "$p" && out+=("$p"); done
    done
    REMOVALS=${out[*]}
}
cli_undo() {
    cli_scan
    local ids=() id list=() i ok=0 bad=0 before=$SCORE
    IFS=',' read -ra ids <<<"$UNDO_ARG"
    if [[ $UNDO_ARG == all ]]; then changed_ids; ids=("${CHANGED[@]}"); fi
    for id in "${ids[@]}"; do
        ctl_index "$id" || die "unknown control '$id' (see --list-changes)" 2
        if [[ -d $CHG_DIR/$id ]]; then list+=("$CI"); else say "  Nothing is recorded for $id — it was not changed by this script, or was already undone."; fi
    done
    ((${#list[@]})) || return 0
    mapfile -t list < <(printf '%s\n' "${list[@]}" | sort -rn) # last applied first
    if ((DRY_RUN)); then text_header "undo preview — nothing will be changed"; else text_header "undo"; fi
    if ((!ASSUME_YES && !DRY_RUN)); then
        for i in "${list[@]}"; do say "    ${C_ID[i]}  ${C_TITLE[i]}"; done
        read -rp "  Undo these ${#list[@]} setting(s)? [y/N] " ans
        [[ $ans == [yY]* ]] || { say "  Cancelled."; return 1; }
    fi
    new_run
    for i in "${list[@]}"; do
        fit "${C_TITLE[i]}" 55
        printf '  %-10s %s ' "${C_ID[i]}" "$FIT"
        if undo_one "$i"; then say "${GRN}✔${R}"; ((ok++)); else say "${RED}✘${R}"; ((bad++)); fi
    done
    finalize_run
    combined_plan >"$RUN_DIR/report.txt"
    if ((DRY_RUN)); then
        say ""
        colorize_plan <"$RUN_DIR/report.txt"
        rm -rf "$RUN_DIR"
        return 0
    fi
    cli_scan
    history_add undo "$ok" "$bad" "$before" "$SCORE" "undo ${UNDO_ARG}"
    say ""
    ((PLAN_PROBLEMS)) && sed -n '2,/^$/p' "$RUN_DIR/report.txt" | sed 's/^/  /' | colorize_plan
    grep -h '⚠' "$RUN_DIR"/plan/*.txt 2>/dev/null | sed 's/^/  /' | colorize_plan # things left as they are
    say "  ${BLD}Score${R} $before% → ${BLD}$SCORE%${R}   report: $RUN_DIR/report.txt"
    ((REBOOT_NEEDED)) && say "  ${YEL}↻ Reboot to finish.${R}"
    return $((bad > 0))
}
cli_pkg() { # reinstall|remove — packages named in PKG_ARG
    local op=$1 names=() p k found ok=0 bad=0 want=removed
    [[ $op == remove ]] && want=installed
    IFS=',' read -ra names <<<"$PKG_ARG"
    ((${#names[@]})) || die "name at least one package (see --list-changes)" 2
    load_pkgs
    load_sshd 2>/dev/null
    pkg_list
    for p in "${names[@]}"; do
        found=0
        for k in "${!PK_NAME[@]}"; do
            [[ ${PK_NAME[k]} == "$p" && ${PK_ACT[k]} == "$want" ]] || continue
            found=1
            ((PK_OK[k])) || die "$p: ${PK_WHY[k]}"
        done
        if ((!found)); then
            if [[ $op == remove ]]; then die "$p was not installed by this script (see --list-changes)" 2
            else die "$p was not removed by this script, or is installed again (see --list-changes)" 2; fi
        fi
    done
    if ((!ASSUME_YES && !DRY_RUN)); then
        if [[ $op == remove ]]; then
            say "  These packages are removed completely, and the settings that depend on them are undone first:"
            for p in "${names[@]}"; do
                pkg_users "$p"
                say "    $p${PU:+   (settings: ${PU[*]})}"
            done
        else say "  Reinstalling: ${names[*]}"; fi
        read -rp "  Continue? [y/N] " ans
        [[ $ans == [yY]* ]] || { say "  Cancelled."; return 1; }
    fi
    new_run
    for p in "${names[@]}"; do
        printf '  %-9s %-40s ' "$op" "$p"
        if [[ $op == remove ]]; then pkg_uninstall "$p"; else pkg_reinstall "$p"; fi
        if (($? == 0)); then say "${GRN}✔${R}"; ((ok++)); else say "${RED}✘${R}"; ((bad++)); fi
    done
    finalize_run
    combined_plan >"$RUN_DIR/report.txt"
    if ((DRY_RUN)); then
        say ""
        colorize_plan <"$RUN_DIR/report.txt"
        rm -rf "$RUN_DIR"
        return 0
    fi
    history_add package "$ok" "$bad" 0 0 "$op ${names[*]}"
    ((bad)) && sed -n '2,/^$/p' "$RUN_DIR/report.txt" | sed 's/^/  /' | colorize_plan
    say "  report: $RUN_DIR/report.txt"
    return $((bad > 0))
}
cli_restore_run() {
    restore_run "$RESTORE_ID"
    RUN_ID=$(date +%Y%m%d-%H%M%S)
    drop_records_of "${RESTORE_ID#run-}"
    history_add restore 0 0 0 0 "restored run ${RESTORE_ID#run-}"
}
cli_restore_snapshot() {
    local f=$RESTORE_ID
    [[ -n $f ]] || die "--restore-snapshot needs a file name (see --list-runs)" 2
    [[ $f == */* ]] || f=$SNAP_DIR/$f
    [[ -r $f ]] || die "snapshot not found: $f"
    if ((!ASSUME_YES)); then
        if ((RESTORE_ALL)); then say "  ${YEL}The whole of /etc goes back to this snapshot — including users, passwords and anything else changed since.${R}"; fi
        read -rp "  Restore from ${f##*/}? [y/N] " ans
        [[ $ans == [yY]* ]] || { say "  Cancelled."; return 1; }
    fi
    new_run
    take_snapshot && say "  The current /etc was saved first: $SNAPSHOT"
    restore_snapshot "$f" "$RESTORE_ALL" || return 1
    history_add restore 0 0 0 0 "snapshot ${f##*/}$( ((RESTORE_ALL)) && echo ' (all of /etc)')"
}
cli_list() {
    local i
    for ((i = 0; i < NCTL; i++)); do
        printf '%-10s %-2s %-5s %-4s %s%s\n' "${C_ID[i]}" "${C_SEC[i]}" "${C_LVL[i]}" "${C_PROF[i]}" "${C_TITLE[i]}" "${C_RISK[i]:+  ⚠ ${C_RISK[i]}}"
    done
}

# =================================================================================
#  Mission Control — pure Bash terminal UI
# =================================================================================
E=$'\e['
SPACES="" HLINE=""
TRUECOLOR=0
P_BG=234 P_BG2=235 P_SEL=238 P_BORDER=61 P_TXT=252 P_DIM=243 P_ACC=213 P_MODAL=236
N0=""
COLS=0 LINES=0 LIW=0 RIW=0 PH=0
ROWS=() CUR=0 TOP=0 FOCUS=tree BTN=0 SHOW_ALL=0
MSG="" MSG_T=0 RESIZED=0 SCORE_SHOWN=0
# The first letter of each button is its shortcut key, except Apply: it is orange and has no
# shortcut, so it cannot be pressed by accident.
BUTTONS=("Profile" "Settings" "Audit" "Dry run" "Apply" "Help" "Quit")
BTN_ICON=("◈" "≡" "▶" "◇" "✦" "?" "✕")
BTN_APPLY=4
SETTINGS_SIG0="" SETTINGS_REVIEWED=0
SPIN=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
GCOL=(196 202 208 214 220 226 190 154 118 82 46)
HG256=(199 163 164 128 129 93 99 63 69 33 39 38 44 43 49)
GOLD256=(136 178 220 221 222 229 230 229 222 221 220 178) # dark gold → shine → dark gold
GOLDBAR=(136 136 178 178 220 220 221 222 222 228 229)
GOLDSEQ=() GOLD_DIV=4
HDR="" HDR_COLS=0

tui_strings() {
    printf -v SPACES '%*s' 600 ''
    HLINE=${SPACES// /─}
    [[ ${COLORTERM:-} == @(truecolor|24bit) ]] && TRUECOLOR=1
    N0="${E}0;38;5;${P_TXT};48;5;${P_BG}m"
}
fit() { # text width → FIT (plain, exactly width chars)
    local s=$1 w=$2
    ((w <= 0)) && { FIT=""; return; }
    if ((${#s} > w)); then FIT="${s:0:w-1}…"; else FIT="$s${SPACES:0:w-${#s}}"; fi
}
wrap() { # text width → WRAP[]
    local w=$2 line="" word
    WRAP=()
    read -ra _words <<<"$1"
    for word in "${_words[@]}"; do
        while ((${#word} > w)); do
            [[ -n $line ]] && { WRAP+=("$line"); line=""; }
            WRAP+=("${word:0:w}")
            word=${word:w}
        done
        if [[ -n $line ]] && ((${#line} + ${#word} + 1 > w)); then WRAP+=("$line"); line=$word
        else line=${line:+$line }$word; fi
    done
    [[ -n $line ]] && WRAP+=("$line")
}
c() { CC="${E}0;38;5;${1};48;5;${2:-$P_BG}m"; }      # colour pair → CC
cb() { CC="${E}0;1;38;5;${1};48;5;${2:-$P_BG}m"; }   # bold

tui_size() {
    local sz
    sz=$(stty size 2>/dev/null) # asks the terminal on stdin, so it works whatever stdout/stderr are
    if [[ $sz =~ ^([0-9]+)\ ([0-9]+)$ ]] && ((BASH_REMATCH[1] > 0 && BASH_REMATCH[2] > 0)); then
        LINES=${BASH_REMATCH[1]} COLS=${BASH_REMATCH[2]}
    else
        LINES=$(tput lines 2>/dev/null || echo 24) COLS=$(tput cols 2>/dev/null || echo 80)
    fi
    LIW=$((COLS * 46 / 100))
    ((LIW < 44)) && LIW=44
    RIW=$((COLS - 3 - LIW))
    PH=$((LINES - 6))
    HDR_COLS=0
}

TUI_ACTIVE=0 TUI_ERR=""
tui_init() {
    TTY_SAVED=$(stty -g)
    stty -echo -icanon 2>/dev/null
    # Anything a tool prints on stderr would scribble over the screen: keep it in a log instead.
    TUI_ERR=$(mktemp /tmp/cis-hardening-tui.XXXXXX) && exec 3>&2 2>>"$TUI_ERR"
    TUI_ACTIVE=1
    printf '\e[?1049h\e[?25l\e[?7l\e[?1000l'
    tui_strings
    tui_size
    trap 'RESIZED=1' WINCH
    trap 'tui_end; exit 130' INT TERM HUP
}
tui_end() {
    ((TUI_ACTIVE)) || return 0
    TUI_ACTIVE=0
    splash_bg_stop
    printf '\e[0m\e[?7h\e[?25h\e[?1049l'
    [[ -n ${TTY_SAVED:-} ]] && stty "$TTY_SAVED" 2>/dev/null
    [[ -n $TUI_ERR ]] && exec 2>&3 3>&-
    if [[ -s $TUI_ERR ]]; then
        printf '%s\n' "${GRY}Diagnostics from system tools were saved to $TUI_ERR${R}"
    else
        [[ -n $TUI_ERR ]] && rm -f "$TUI_ERR"
    fi
}

read_key() { # [timeout] → KEY
    local k k2 k3 rest
    KEY=""
    if [[ -n ${1:-} ]]; then
        IFS= read -rsn1 -t "$1" k || { KEY=TIMEOUT; return; }
    else
        IFS= read -rsn1 k || { KEY=TIMEOUT; return; }
    fi
    case $k in
        $'\e')
            IFS= read -rsn1 -t 0.02 k2
            if [[ $k2 == '[' || $k2 == O ]]; then
                IFS= read -rsn1 -t 0.02 k3
                case $k3 in
                    A) KEY=UP ;; B) KEY=DOWN ;; C) KEY=RIGHT ;; D) KEY=LEFT ;; H) KEY=HOME ;; F) KEY=END ;;
                    P) KEY=F1 ;; Z) KEY=BTAB ;;
                    [0-9])
                        rest=$k3
                        while IFS= read -rsn1 -t 0.02 k3 && [[ $k3 != '~' ]]; do rest+=$k3; done
                        case $rest in 1 | 7) KEY=HOME ;; 4 | 8) KEY=END ;; 5) KEY=PGUP ;; 6) KEY=PGDN ;; 11) KEY=F1 ;; 21) KEY=F10 ;; *) KEY=NONE ;; esac ;;
                    *) KEY=NONE ;;
                esac
            else
                KEY=ESC
            fi ;;
        '') KEY=ENTER ;;
        ' ') KEY=SPACE ;;
        $'\t') KEY=TAB ;;
        $'\x7f' | $'\b') KEY=BKSP ;;
        *) KEY=$k ;;
    esac
}

# ---- colour helpers ------------------------------------------------------------
grad_color() { # position 0..1000 → GC (escape for background)
    local p=$1
    if ((TRUECOLOR)); then
        local stops=(255 61 172 142 68 173 60 100 220 0 200 210) seg r g b t
        seg=$((p * 3 / 1001))
        t=$((p * 3 - seg * 1000))
        ((t > 1000)) && t=1000
        local i=$((seg * 3)) j=$((seg * 3 + 3))
        r=$((stops[i] + (stops[j] - stops[i]) * t / 1000))
        g=$((stops[i + 1] + (stops[j + 1] - stops[i + 1]) * t / 1000))
        b=$((stops[i + 2] + (stops[j + 2] - stops[i + 2]) * t / 1000))
        GC="48;2;$r;$g;$b"
    else
        GC="48;5;${HG256[p * (${#HG256[@]} - 1) / 1000]}"
    fi
}
build_header() { # gradient title bar → HDR
    local left=" ◢◤ AUREUM CIS HARDENING   ✦ MISSION CONTROL   v$APP_VERSION" right="$HOSTNAME · $OS_NAME · $VIRT " plain x last="" ch
    plain="$left${SPACES:0:COLS}"
    plain=${plain:0:COLS-${#right}}$right
    plain=${plain:0:COLS}
    HDR=""
    for ((x = 0; x < COLS; x++)); do
        grad_color $((x * 1000 / (COLS > 1 ? COLS - 1 : 1)))
        ch=${plain:x:1}
        if [[ $GC != "$last" ]]; then HDR+="${E}0;1;38;5;231;${GC}m"; last=$GC; fi
        HDR+=$ch
    done
    HDR_COLS=$COLS
}
tui_gauge() { # pct width [bg] → GAUGE
    local p=$1 w=$2 bg=${3:-$P_BG2} cells full part i col
    local parts=(" " ▏ ▎ ▍ ▌ ▋ ▊ ▉)
    ((p < 0)) && p=0
    ((p > 100)) && p=100
    cells=$((p * w * 8 / 100)) full=$((cells / 8)) part=$((cells % 8))
    GAUGE=""
    for ((i = 0; i < w; i++)); do
        col=${GCOL[i * 10 / (w > 1 ? w - 1 : 1)]}
        if ((i < full)); then GAUGE+="${E}0;38;5;${col};48;5;${bg}m█"
        elif ((i == full && part > 0)); then GAUGE+="${E}0;38;5;${col};48;5;${bg}m${parts[part]}"
        else GAUGE+="${E}0;38;5;237;48;5;${bg}m░"; fi
    done
}
status_glyph() { # status → SG (glyph) SGC (colour)
    case $1 in
        pass) SG="✔" SGC=84 ;; fail) SG="✘" SGC=203 ;; manual) SG="◆" SGC=221 ;;
        na) SG="○" SGC=242 ;; pend) SG="↻" SGC=87 ;; *) SG="·" SGC=240 ;;
    esac
}
pill() { # text bg → PILL PILL_LEN
    PILL="${E}0;1;38;5;231;48;5;${2}m $1 " PILL_LEN=$((${#1} + 2))
}

# ---- tree ------------------------------------------------------------------------
rebuild_rows() {
    local k i keep=${ROWS[CUR]:-}
    ROWS=()
    for k in "${S_KEYS[@]}"; do
        ROWS+=("S:$k")
        ((S_OPEN[$k])) || continue
        for ((i = 0; i < NCTL; i++)); do
            [[ ${C_SEC[i]} == "$k" ]] || continue
            ((SHOW_ALL)) || is_extra "$i" || in_profile "$i" || continue
            ROWS+=("C:$i")
        done
    done
    CUR=0
    if [[ -n $keep ]]; then
        for i in "${!ROWS[@]}"; do [[ ${ROWS[i]} == "$keep" ]] && { CUR=$i; break; }; done
    fi
    clamp_cursor
}
clamp_cursor() {
    local n=${#ROWS[@]}
    ((CUR >= n)) && CUR=$((n - 1))
    ((CUR < 0)) && CUR=0
    ((CUR < TOP)) && TOP=$CUR
    ((CUR >= TOP + PH)) && TOP=$((CUR - PH + 1))
    ((TOP > n - PH)) && TOP=$((n - PH))
    ((TOP < 0)) && TOP=0
}
declare -A SS_P=() SS_F=() SS_M=() SS_T=() SS_SEL=()
section_stats() {
    local k i s
    for k in "${S_KEYS[@]}"; do SS_P[$k]=0 SS_F[$k]=0 SS_M[$k]=0 SS_T[$k]=0 SS_SEL[$k]=0; done
    for ((i = 0; i < NCTL; i++)); do
        s=${C_SEC[i]}
        ((C_SEL[i])) && ((SS_SEL[$s]++))
        if [[ $s != X ]]; then
            is_extra "$i" && continue # an extra inside a CIS section is not part of its tally
            in_profile "$i" || continue
        fi
        case ${C_STATUS[i]} in
            pass | pend) ((SS_P[$s]++)); ((SS_T[$s]++)) ;;
            fail) ((SS_F[$s]++)); ((SS_T[$s]++)) ;;
            manual) ((SS_M[$s]++)) ;;
        esac
    done
}
tree_line() { # row-index → TL (exactly LIW visible chars)
    local r=$1 e=${ROWS[$1]} rb=$P_BG cur=0 k i col
    [[ $r == "$CUR" && $FOCUS == tree ]] && rb=$P_SEL cur=1
    [[ $r == "$CUR" && $FOCUS != tree ]] && rb=236
    if [[ $e == S:* ]]; then
        k=${e#S:} col=${S_COLOR[$k]}
        local fold="▸" right bar="" n t=${SS_T[$k]} p=${SS_P[$k]} f
        ((S_OPEN[$k])) && fold="▾"
        right=" $p/$t "
        n=$((LIW - 16 - ${#k} - ${#right}))
        fit "${S_TITLE[$k]}" "$n"
        f=0
        ((t > 0)) && f=$((p * 6 / t))
        for ((i = 0; i < 6; i++)); do
            if ((i < f)); then bar+="${E}0;38;5;${col};48;5;${rb}m▰"; else bar+="${E}0;38;5;239;48;5;${rb}m▱"; fi
        done
        local lead=" "
        ((cur)) && lead="${E}0;38;5;${col};48;5;${rb}m▌"
        TL="${lead}${E}0;1;38;5;${col};48;5;${rb}m${fold} ${E}0;38;5;${col};48;5;${rb}m██ ${E}0;1;38;5;231;48;5;${rb}m${k}  ${FIT}${E}0;38;5;${P_DIM};48;5;${rb}m${right}${bar}${E}0;48;5;${rb}m  "
        return
    fi
    i=${e#C:}
    col=${S_COLOR[${C_SEC[i]}]}
    local box glyph lvl lvlc=245 title tc=$P_TXT risk=" " inprof=1
    is_extra "$i" || in_profile "$i" || inprof=0
    if selectable "$i"; then
        if ((C_SEL[i])); then box="${E}0;38;5;${P_DIM};48;5;${rb}m[${E}0;1;38;5;${col};48;5;${rb}m■${E}0;38;5;${P_DIM};48;5;${rb}m]"
        else box="${E}0;38;5;${P_DIM};48;5;${rb}m[ ]"; fi
    else
        box="${E}0;38;5;238;48;5;${rb}m · "
    fi
    status_glyph "${C_STATUS[i]}"
    lvl_of "$i"
    lvl="L$LV"
    is_extra "$i" && lvl="+ "
    ((inprof)) || { tc=242 lvlc=215; }
    [[ -n ${C_RISK[i]} ]] && risk="${E}0;38;5;215;48;5;${rb}m⚠"
    fit "${C_ID[i]}" 9
    local idt=$FIT
    fit "${C_TITLE[i]}" $((LIW - 25))
    local lead=" "
    ((cur)) && lead="${E}0;38;5;${col};48;5;${rb}m▌"
    TL="${lead}${E}0;48;5;${rb}m  ${box} ${E}0;1;38;5;${SGC};48;5;${rb}m${SG} ${E}0;38;5;${P_DIM};48;5;${rb}m${idt} ${E}0;38;5;${tc};48;5;${rb}m${FIT} ${risk}${E}0;48;5;${rb}m ${E}0;38;5;${lvlc};48;5;${rb}m${lvl}${E}0;48;5;${rb}m "
}

# ---- right pane --------------------------------------------------------------------
RP=()
rp_line() { # plain-text colour [bold] → appends padded line
    fit "$1" $((RIW - 2))
    if [[ -n ${3:-} ]]; then RP+=("${E}0;1;38;5;${2};48;5;${P_BG}m ${FIT} "); else RP+=("${E}0;38;5;${2};48;5;${P_BG}m ${FIT} "); fi
}
rp_raw() { # coloured-string visible-length
    local pad=$((RIW - 2 - $2))
    ((pad < 0)) && pad=0
    RP+=("${N0} $1${N0}${SPACES:0:pad} ")
}
rp_rule() { RP+=("${E}0;38;5;238;48;5;${P_BG}m ${HLINE:0:RIW-2} "); }
rp_wrap() { # text colour [indent]
    local l ind=${3:-}
    wrap "$1" $((RIW - 2 - ${#ind}))
    for l in "${WRAP[@]}"; do rp_line "$ind$l" "$2"; done
}
rp_field() { # label value-coloured value-len
    local lab
    printf -v lab '%-9s' "$1"
    rp_raw "${E}0;38;5;${P_DIM};48;5;${P_BG}m$lab$2" $((9 + $3))
}
build_right() {
    RP=()
    local e=${ROWS[CUR]:-}
    [[ -z $e ]] && return
    if [[ $e == S:* ]]; then build_right_section "${e#S:}"; return; fi
    local i=${e#C:} col st v l pills plen
    col=${S_COLOR[${C_SEC[i]}]}
    rp_line "" "$P_TXT"
    wrap "◆ ${C_TITLE[i]}" $((RIW - 2))
    for l in "${WRAP[@]}"; do rp_line "$l" "$col" bold; done
    if is_extra "$i"; then rp_line "Extra ${C_ID[i]}  ·  ${S_TITLE[${C_SEC[i]}]}" "$P_DIM"
    else rp_line "CIS ${C_ID[i]}  ·  ${S_TITLE[${C_SEC[i]}]}" "$P_DIM"; fi
    is_extra "$i" && rp_line "Not part of the CIS benchmark — optional extra" 215
    rp_rule
    case ${C_STATUS[i]} in
        pass) pill PASS 28 ;; fail) pill FAIL 160 ;; manual) pill REVIEW 136 ;; na) pill "N/A" 240 ;; pend) pill "REBOOT" 31 ;; *) pill "?" 240 ;;
    esac
    rp_field "STATUS" "$PILL" "$PILL_LEN"
    if [[ -n ${C_DETAIL[i]} ]]; then wrap "${C_DETAIL[i]}" $((RIW - 13)); for l in "${WRAP[@]}"; do rp_line "         $l" 250; done; fi
    # level pills
    pills="" plen=0
    if ! is_extra "$i"; then
        local lv
        addpill() { pills+="${E}0;1;38;5;${2};48;5;${3}m $1 ${N0} "; plen=$((plen + ${#1} + 3)); }
        case ${C_LVL[i]} in
            1 | 2) addpill "Level ${C_LVL[i]}" 16 "$col" ;;
            *) addpill "Server L${C_LVL[i]:1:1}" 16 "$col"; addpill "Workstation L${C_LVL[i]:3:1}" 16 "$col" ;;
        esac
        if [[ ${C_LVL[i]} == [12] ]]; then
            [[ ${C_PROF[i]} == *S* ]] && addpill "Server" 231 239
            [[ ${C_PROF[i]} == *W* ]] && addpill "Workstation" 231 239
        fi
        in_profile "$i" || { pills+="${E}0;38;5;215;48;5;${P_BG}mnot in your profile"; plen=$((plen + 19)); }
        rp_field "LEVEL" "$pills" $plen
    fi
    if selectable "$i"; then
        if ((C_SEL[i])); then rp_field "APPLY" "${E}0;1;38;5;${col};48;5;${P_BG}m■ selected — will be applied" 28
        else rp_field "APPLY" "${E}0;38;5;${P_DIM};48;5;${P_BG}m□ not selected (Space to select)" 31; fi
    else
        rp_field "APPLY" "${E}0;38;5;${P_DIM};48;5;${P_BG}m· review only" 13
    fi
    if [[ -n ${C_RISK[i]} ]]; then
        fit "⚠ ${C_RISK[i]}" $((RIW - 13))
        rp_field "RISK" "${E}0;38;5;215;48;5;${P_BG}m$FIT" $((RIW - 13))
        ((C_INUSE[i])) && rp_line "         in use on this host — not pre-selected" 209
    else
        rp_field "RISK" "${E}0;38;5;${P_DIM};48;5;${P_BG}mlow" 3
    fi
    rp_rule
    rp_line "WHY" "$P_DIM"
    rp_wrap "${C_DESC[i]}" "$P_TXT"
    rp_line "" "$P_TXT"
    rp_line "WHAT APPLY DOES" "$P_DIM"
    rp_wrap "$(ctl_fix "$i")" 117
}
build_right_section() {
    local k=$1 col=${S_COLOR[$1]} t n
    rp_line "" "$P_TXT"
    rp_line "██  $k  ${S_TITLE[$k]^^}" "$col" bold
    rp_rule
    rp_line "" "$P_TXT"
    local labels=("✔ Pass" "✘ Fail" "◆ Review") vals=("${SS_P[$k]}" "${SS_F[$k]}" "${SS_M[$k]}") cols=(84 203 221) j bw max=1
    for n in "${vals[@]}"; do ((n > max)) && max=$n; done
    for j in 0 1 2; do
        bw=$((vals[j] * (RIW - 26) / max))
        fit "${labels[j]}" 10
        local num
        printf -v num '%4s  ' "${vals[j]}"
        t="${E}0;38;5;${cols[j]};48;5;${P_BG}m$FIT$num"
        local bar=${SPACES:0:bw}
        rp_raw "$t${E}0;38;5;${cols[j]};48;5;${P_BG}m${bar// /▇}" $((16 + bw))
    done
    rp_line "" "$P_TXT"
    rp_line "${SS_SEL[$k]} control(s) selected for apply" "$P_TXT"
    rp_line "" "$P_TXT"
    rp_line "Enter  fold / unfold this section" "$P_DIM"
    rp_line "Space  select all failing controls here (again to clear)" "$P_DIM"
    [[ $k == X ]] && { rp_line "" "$P_TXT"; rp_wrap "Extras are the v1 features that go beyond the CIS benchmark. They are never selected automatically (except undoing risky v1.0 settings) and do not count towards the score." 215; }
}

# ---- main screen -------------------------------------------------------------------
draw_too_small() {
    printf '%s\e[2J\e[H' "$N0"
    printf '  Terminal too small: %sx%s (need at least 100x28).\n  Resize the window, or press q to quit.' "$COLS" "$LINES"
}
draw_main() {
    if ((COLS < 100 || LINES < 28)); then draw_too_small; return; fi
    ((HDR_COLS == COLS)) || build_header
    section_stats
    count_selected
    local OUT="${E}?25l${E}1;1H$HDR" r i bc=$P_BORDER prof
    # info bar
    prof="Level $PROFILE_LVL · $([[ $PROFILE_TYPE == S ]] && echo Server || echo Workstation)"
    local gw=22
    ((COLS < 125)) && gw=10
    tui_gauge "$SCORE_SHOWN" "$gw"
    local info_plain=" PROFILE ◂ $prof ▸   │  ■ $NSEL selected  │  SCORE " info2=" $SCORE_SHOWN%  │  ✔ $CNT_PASS  ✘ $CNT_FAIL  ◆ $CNT_MAN  ↻ $CNT_PEND "
    local used=$((${#info_plain} + gw + ${#info2}))
    local msg=${SPACES:0:COLS-used} msg_on=0 dl=""
    ((COLS - used < 0)) && msg=""
    if ((${#DISK_LOW[@]})) && ((COLS - used >= 14)); then
        dl=" ⚠ low disk: ${DISK_LOW[0]}"
        ((${#DISK_LOW[@]} > 1)) && dl+=" +$((${#DISK_LOW[@]} - 1))"
        ((${#dl} > COLS - used)) && dl=" ⚠ low disk ×${#DISK_LOW[@]}" # narrow terminal: just the count
        fit "$dl" $((COLS - used))
        msg="${E}0;1;38;5;203;48;5;${P_BG2}m$FIT"
    fi
    [[ -n $MSG ]] && ((SECONDS - MSG_T < 6)) && msg_on=1
    OUT+="${E}2;1H${E}0;38;5;${P_DIM};48;5;${P_BG2}m PROFILE ${E}0;1;38;5;${P_ACC};48;5;${P_BG2}m◂ $prof ▸${E}0;38;5;240;48;5;${P_BG2}m   │  ${E}0;38;5;${P_ACC};48;5;${P_BG2}m■ ${E}0;1;38;5;231;48;5;${P_BG2}m$NSEL${E}0;38;5;${P_DIM};48;5;${P_BG2}m selected  ${E}0;38;5;240;48;5;${P_BG2}m│  ${E}0;38;5;${P_DIM};48;5;${P_BG2}mSCORE $GAUGE${E}0;1;38;5;231;48;5;${P_BG2}m $SCORE_SHOWN%${E}0;38;5;240;48;5;${P_BG2}m  │  ${E}0;38;5;84;48;5;${P_BG2}m✔ $CNT_PASS  ${E}0;38;5;203;48;5;${P_BG2}m✘ $CNT_FAIL  ${E}0;38;5;221;48;5;${P_BG2}m◆ $CNT_MAN  ${E}0;38;5;87;48;5;${P_BG2}m↻ $CNT_PEND ${E}0;38;5;222;48;5;${P_BG2}m$msg"
    # borders
    local lt=" ◆ CONTROLS " rt=" ◆ DETAILS "
    ((SHOW_ALL)) && lt=" ◆ CONTROLS · all levels "
    OUT+="${E}3;1H${E}0;38;5;${bc};48;5;${P_BG}m╭─${E}0;1;38;5;${P_ACC};48;5;${P_BG}m${lt}${E}0;38;5;${bc};48;5;${P_BG}m${HLINE:0:LIW-${#lt}-1}┬─${E}0;1;38;5;117;48;5;${P_BG}m${rt}${E}0;38;5;${bc};48;5;${P_BG}m${HLINE:0:RIW-${#rt}-1}╮"
    build_right
    local vb="${E}0;38;5;${bc};48;5;${P_BG}m│" sb
    for ((r = 0; r < PH; r++)); do
        i=$((TOP + r))
        if ((i < ${#ROWS[@]})); then tree_line "$i"; else TL="${N0}${SPACES:0:LIW}"; fi
        # scrollbar on the middle border
        sb=$vb
        if ((${#ROWS[@]} > PH)); then
            local th=$((PH * PH / ${#ROWS[@]})) tp=$((TOP * PH / ${#ROWS[@]}))
            ((th < 1)) && th=1
            ((r >= tp && r < tp + th)) && sb="${E}0;38;5;${P_ACC};48;5;${P_BG}m┃"
        fi
        OUT+="${E}$((r + 4));1H${vb}${TL}${sb}${RP[r]:-${N0}${SPACES:0:RIW}}${vb}"
    done
    OUT+="${E}$((PH + 4));1H${E}0;38;5;${bc};48;5;${P_BG}m╰${HLINE:0:LIW}┴${HLINE:0:RIW}╯"
    # buttons
    local b bl="" blen=0 name
    for b in "${!BUTTONS[@]}"; do
        name=${BUTTONS[b]}
        if ((b == BTN_APPLY)); then # orange at rest, red when it has the focus
            if [[ $FOCUS == buttons && $b == "$BTN" ]]; then bl+="${E}0;1;38;5;231;48;5;196m ▶ $name ${E}0;48;5;${P_BG2}m "
            else bl+="${E}0;1;38;5;231;48;5;166m ${BTN_ICON[b]} $name ${E}0;48;5;${P_BG2}m "; fi
        elif [[ $FOCUS == buttons && $b == "$BTN" ]]; then
            grad_color $((b * 1000 / (${#BUTTONS[@]} - 1)))
            bl+="${E}0;1;38;5;231;${GC}m ${BTN_ICON[b]} ${E}0;1;4;38;5;226;${GC}m${name:0:1}${E}0;1;38;5;231;${GC}m${name:1} ${E}0;48;5;${P_BG2}m "
        else
            bl+="${E}0;38;5;${P_DIM};48;5;237m ${BTN_ICON[b]} ${E}0;1;38;5;220;48;5;237m${name:0:1}${E}0;38;5;${P_TXT};48;5;237m${name:1} ${E}0;48;5;${P_BG2}m "
        fi
        blen=$((blen + ${#name} + 5))
    done
    OUT+="${E}$((LINES - 1));1H${E}0;48;5;${P_BG2}m ${bl}${SPACES:0:COLS-blen-1}"
    local hint=" ↑↓ move  ←→ fold  ␣ select  ⏎ open  ⇥ buttons  / find  l show all levels  A select all failing  N select none"
    if ((msg_on)); then # messages take over the key-hint line, where there is room for the whole text
        fit " ● $MSG" "$COLS"
        OUT+="${E}${LINES};1H${E}0;1;38;5;222;48;5;233m${FIT}"
    else
        fit "$hint" "$COLS"
        OUT+="${E}${LINES};1H${E}0;38;5;${P_DIM};48;5;233m${FIT}"
    fi
    printf '%s' "$OUT"
}

flash() { MSG=$1 MSG_T=$SECONDS; }

# ---- modals ------------------------------------------------------------------------
MODAL_OUT=""
modal_frame() { # w h title colour → MX MY MW MH
    local w=$1 h=$2 t=" $3 " col=${4:-$P_ACC} x y r
    ((w > COLS - 4)) && w=$((COLS - 4))
    ((h > LINES - 2)) && h=$((LINES - 2))
    x=$(((COLS - w) / 2 + 1)) y=$(((LINES - h) / 2 + 1))
    MX=$((x + 2)) MY=$((y + 1)) MW=$((w - 4)) MH=$((h - 2))
    local o="${E}${y};${x}H${E}0;38;5;${col};48;5;${P_MODAL}m╭─${E}0;1;38;5;231;48;5;${col}m${t}${E}0;38;5;${col};48;5;${P_MODAL}m${HLINE:0:w-${#t}-3}╮"
    for ((r = 1; r < h - 1; r++)); do
        o+="${E}$((y + r));${x}H${E}0;38;5;${col};48;5;${P_MODAL}m│${SPACES:0:w-2}│${E}0;48;5;232m "
    done
    o+="${E}$((y + h - 1));${x}H${E}0;38;5;${col};48;5;${P_MODAL}m╰${HLINE:0:w-2}╯${E}0;48;5;232m "
    o+="${E}$((y + h));$((x + 1))H${E}0;48;5;232m${SPACES:0:w}"
    printf '%s' "$o"
}
mput() { printf '%s' "${E}$1;$2H$3"; } # row col coloured-text
mline() { # row plain [style: n|b|w|d|a] — fitted to modal width
    local st=${3:-n} cc
    case $st in b) cc="${E}0;1;38;5;231;48;5;${P_MODAL}m" ;; w) cc="${E}0;38;5;215;48;5;${P_MODAL}m" ;;
        d) cc="${E}0;38;5;${P_DIM};48;5;${P_MODAL}m" ;; a) cc="${E}0;1;38;5;${P_ACC};48;5;${P_MODAL}m" ;; g) cc="${E}0;38;5;84;48;5;${P_MODAL}m" ;;
        *) cc="${E}0;38;5;${P_TXT};48;5;${P_MODAL}m" ;; esac
    fit "$2" "$MW"
    mput "$1" "$MX" "$cc$FIT"
}
draw_buttons() { # row btn-array-name selected
    local -n _b=$2
    local s="" k t w=0
    for k in "${!_b[@]}"; do t="  ${_b[k]}  "; w=$((w + ${#t} + 2)); done
    local x=$((MX + MW - w + 2))
    for k in "${!_b[@]}"; do
        t="  ${_b[k]}  "
        if ((k == $3)); then s+="${E}0;1;38;5;231;48;5;${P_ACC}m$t${E}0;48;5;${P_MODAL}m  "; else s+="${E}0;38;5;${P_TXT};48;5;239m$t${E}0;48;5;${P_MODAL}m  "; fi
    done
    mput "$1" "$x" "$s"
}
# dialog TITLE COLOUR "lines (\n-separated, prefix !=warn #=bold ~=dim +=green)" "Btn1|Btn2" default → DLG
dialog() {
    local title=$1 col=$2 body=$3 def=${5:-0} lines=() btns l n r
    IFS='|' read -ra btns <<<"$4"
    mapfile -t lines <<<"$body"
    local w=0
    for l in "${lines[@]}"; do ((${#l} > w)) && w=${#l}; done
    w=$((w + 8))
    ((w < 50)) && w=50
    ((w > 96)) && w=96
    modal_frame "$w" $((${#lines[@]} + 6)) "$title" "$col"
    r=$((MY + 1))
    for l in "${lines[@]}"; do
        case ${l:0:1} in '!') mline "$r" "${l:1}" w ;; '#') mline "$r" "${l:1}" b ;; '~') mline "$r" "${l:1}" d ;; '+') mline "$r" "${l:1}" g ;; *) mline "$r" "$l" ;; esac
        ((r++))
    done
    DLG=$def
    while true; do
        draw_buttons $((MY + MH - 1)) btns "$DLG"
        read_key
        case $KEY in
            LEFT | BTAB) ((DLG > 0)) && ((DLG--)) ;;
            RIGHT | TAB) ((DLG < ${#btns[@]} - 1)) && ((DLG++)) ;;
            ENTER | SPACE) return 0 ;;
            ESC | q) DLG=-1; return 1 ;;
        esac
    done
}
# input_dialog TITLE PROMPT DEFAULT → INPUT (returns 1 on Esc)
input_dialog() {
    local title=$1 prompt=$2 val=$3 hint=${4:-}
    modal_frame 76 8 "$title" "$P_ACC"
    mline $((MY + 1)) "$prompt"
    [[ -n $hint ]] && mline $((MY + 3)) "$hint" d
    mline $((MY + 4)) "Enter to accept · Esc to cancel" d
    while true; do
        fit "$val" $((MW - 2))
        mput $((MY + 2)) "$MX" "${E}0;38;5;231;48;5;238m ${FIT} "
        mput $((MY + 2)) $((MX + 1 + (${#val} < MW - 2 ? ${#val} : MW - 2))) "${E}0;5;38;5;${P_ACC};48;5;238m▏"
        read_key
        case $KEY in
            ENTER) INPUT=$val; return 0 ;;
            ESC) return 1 ;;
            BKSP) val=${val%?} ;;
            SPACE) val+=" " ;;
            TIMEOUT | NONE | UP | DOWN | LEFT | RIGHT | HOME | END | PGUP | PGDN | TAB | BTAB | F1 | F10) ;;
            *) ((${#KEY} == 1)) && val+=$KEY ;;
        esac
    done
}
# list_dialog TITLE item... → LIST (index, -1 on Esc).
# Optional per item: LIST_DESC (description, wrapped) and LIST_NOTE (one highlighted line).
LIST_DESC=() LIST_NOTE=() LIST_OFF=()
list_dialog() {
    local title=$1 items k w=30 nd=${#LIST_DESC[@]} extra=0 dl=5 n vis top=0 r cc
    shift
    items=("$@")
    n=${#items[@]}
    for k in "${items[@]}"; do ((${#k} + 8 > w)) && w=$((${#k} + 8)); done
    # With LIST_DESC set (one text per item) the box grows a panel describing the highlighted item.
    if ((nd)); then
        ((w < 76)) && w=76
        extra=$((dl + 3))
    fi
    vis=$((LINES - 6 - extra)) # long lists scroll inside the box
    ((vis > n)) && vis=$n
    ((vis < 3)) && vis=3
    modal_frame "$w" $((vis + 4 + extra)) "$title" "$P_ACC"
    LIST=${LIST_DEFAULT:-0}
    ((LIST >= n)) && LIST=$((n - 1))
    while true; do
        ((LIST < top)) && top=$LIST
        ((LIST >= top + vis)) && top=$((LIST - vis + 1))
        for ((r = 0; r < vis; r++)); do
            k=$((top + r))
            if ((k >= n)); then mput $((MY + 1 + r)) "$MX" "${E}0;48;5;${P_MODAL}m${SPACES:0:MW}"; continue; fi
            fit "  ${items[k]}" "$MW"
            if ((k == LIST)); then
                if [[ -n ${LIST_OFF[k]:-} ]]; then cc="${E}0;38;5;245;48;5;238m"; else cc="${E}0;1;38;5;231;48;5;${P_ACC}m"; fi
                mput $((MY + 1 + r)) "$MX" "$cc▶${FIT:1}"
            elif [[ -n ${LIST_OFF[k]:-} ]]; then mput $((MY + 1 + r)) "$MX" "${E}0;38;5;241;48;5;${P_MODAL}m$FIT"
            else mput $((MY + 1 + r)) "$MX" "${E}0;38;5;${P_TXT};48;5;${P_MODAL}m$FIT"; fi
        done
        if ((n > vis)); then # more above / below
            ((top > 0)) && mput $((MY + 1)) $((MX + MW - 1)) "${E}0;1;38;5;${P_ACC};48;5;${P_MODAL}m▲"
            ((top + vis < n)) && mput $((MY + vis)) $((MX + MW - 1)) "${E}0;1;38;5;${P_ACC};48;5;${P_MODAL}m▼"
        fi
        if ((nd)); then
            local y=$((MY + vis + 2))
            mput "$y" "$MX" "${E}0;38;5;240;48;5;${P_MODAL}m${HLINE:0:MW}"
            wrap "${LIST_DESC[LIST]:-}" "$MW"
            for ((k = 0; k < dl - 1; k++)); do mline $((y + 1 + k)) "${WRAP[k]:-}"; done
            if [[ -n ${LIST_OFF[LIST]:-} ]]; then mline $((y + dl)) "${LIST_NOTE[LIST]:-}" w; else mline $((y + dl)) "${LIST_NOTE[LIST]:-}" a; fi
            mline $((y + dl + 1)) "↑↓ move · Enter select · Esc back" d
        fi
        read_key
        case $KEY in
            UP) ((LIST > 0)) && ((LIST--)) ;;
            DOWN) ((LIST < n - 1)) && ((LIST++)) ;;
            PGUP) LIST=$((LIST - vis)); ((LIST < 0)) && LIST=0 ;;
            PGDN) LIST=$((LIST + vis)); ((LIST > n - 1)) && LIST=$((n - 1)) ;;
            HOME) LIST=0 ;;
            END) LIST=$((n - 1)) ;;
            ENTER | SPACE)
                [[ -n ${LIST_OFF[LIST]:-} ]] && continue # greyed out: the note says why
                LIST_DEFAULT=0 LIST_DESC=() LIST_NOTE=() LIST_OFF=()
                return 0 ;;
            ESC | q) LIST=-1 LIST_DEFAULT=0 LIST_DESC=() LIST_NOTE=() LIST_OFF=(); return 1 ;;
        esac
    done
}
# viewer TITLE FILE  (scrollable, colourised plan/report/help)
viewer() {
    local title=$1 lines=() top=0 k l cc h w probs=() hint
    mapfile -t lines <"$2"
    for k in "${!lines[@]}"; do [[ ${lines[k]} == "✘ "* ]] && probs+=("$k"); done
    w=$((COLS - 6)) h=$((LINES - 3))
    while true; do
        modal_frame "$w" "$h" "$title" 117
        for ((k = 0; k < MH - 1; k++)); do
            l=${lines[top + k]-}
            l=${l//$'\t'/    }
            case $l in
                ▶*) cc="${E}0;1;38;5;117;48;5;${P_MODAL}m" ;;
                "✘ "*) cc="${E}0;1;38;5;231;48;5;160m"; l=" $l   ← PROBLEM" ;;
                "══"*) cc="${E}0;1;38;5;${P_ACC};48;5;${P_MODAL}m" ;;
                "      +"*) cc="${E}0;38;5;84;48;5;${P_MODAL}m" ;;
                "      -"*) cc="${E}0;38;5;203;48;5;${P_MODAL}m" ;;
                "  ✘"* | "    ✘"*) cc="${E}0;38;5;203;48;5;${P_MODAL}m" ;;
                "  ⚠"* | "    ⚠"* | "  ↻"*) cc="${E}0;38;5;215;48;5;${P_MODAL}m" ;;
                "  = "*) cc="${E}0;38;5;${P_DIM};48;5;${P_MODAL}m" ;;
                \#*) cc="${E}0;1;38;5;${P_ACC};48;5;${P_MODAL}m"; l=${l#\#} ;;
                *) cc="${E}0;38;5;${P_TXT};48;5;${P_MODAL}m" ;;
            esac
            fit "$l" "$MW"
            mput $((MY + k)) "$MX" "$cc$FIT"
        done
        hint="  ↑↓ PgUp PgDn scroll · "
        ((${#probs[@]})) && hint+="n next problem · "
        hint+="q / Esc / Enter close   ($((top + 1))–$((top + MH - 1 < ${#lines[@]} ? top + MH - 1 : ${#lines[@]})) of ${#lines[@]})"
        fit "$hint" "$MW"
        mput $((MY + MH - 1)) "$MX" "${E}0;38;5;${P_DIM};48;5;${P_MODAL}m$FIT"
        read_key
        case $KEY in
            UP) ((top > 0)) && ((top--)) ;;
            DOWN) ((top < ${#lines[@]} - MH + 1)) && ((top++)) ;;
            PGUP) top=$((top - MH + 2)); ((top < 0)) && top=0 ;;
            PGDN) top=$((top + MH - 2)); ((top > ${#lines[@]} - MH + 1)) && top=$((${#lines[@]} - MH + 1)); ((top < 0)) && top=0 ;;
            HOME) top=0 ;;
            END) top=$((${#lines[@]} - MH + 1)); ((top < 0)) && top=0 ;;
            n | N) # jump to the next failed control (wraps round)
                if ((${#probs[@]})); then
                    local nxt=${probs[0]}
                    for k in "${probs[@]}"; do ((k > top + 1)) && { nxt=$k; break; }; done
                    top=$((nxt - 1))
                    ((top < 0)) && top=0
                fi ;;
            q | ESC | ENTER) return ;;
        esac
    done
}

# ---- splash & scanning ---------------------------------------------------------------
declare -A GLYPH=(
    [A]=" ███ |█   █|█████|█   █|█   █" [U]="█   █|█   █|█   █|█   █| ███ "
    [R]="████ |█   █|████ |█  █ |█   █" [E]="█████|█    |████ |█    |█████"
    [M]="█   █|██ ██|█ █ █|█   █|█   █")
LOGO=()
build_logo() {
    local word=AUREUM r ch row line
    LOGO=()
    for r in 0 1 2 3 4; do
        line=""
        for ((ch = 0; ch < ${#word}; ch++)); do
            IFS='|' read -ra row <<<"${GLYPH[${word:ch:1}]}"
            local px=${row[r]}
            px=${px//█/██}
            px=${px// /  }
            line+="$px  "
        done
        LOGO+=("$line")
    done
}
SPL_PHASE=0 SPL_T0=0 SPL_FILE="" SPL_BG_PID="" SPL_CHILD=0
SCAN_STAGE=facts SCAN_I=0 SCAN_LABEL="" TICKER=()
build_gold() { # gold gradient steps for the logo → GOLDSEQ (true colour when the terminal has it)
    GOLDSEQ=()
    local c
    if ((TRUECOLOR)); then
        local stops=(120 82 8 176 128 16 212 175 55 255 215 0 255 232 130 255 248 214) s k r g b up=()
        for ((s = 0; s < 5; s++)); do
            for ((k = 0; k < 3; k++)); do
                r=$((stops[s * 3] + (stops[s * 3 + 3] - stops[s * 3]) * k / 3))
                g=$((stops[s * 3 + 1] + (stops[s * 3 + 4] - stops[s * 3 + 1]) * k / 3))
                b=$((stops[s * 3 + 2] + (stops[s * 3 + 5] - stops[s * 3 + 2]) * k / 3))
                up+=("38;2;$r;$g;$b")
            done
        done
        up+=("38;2;255;248;214")
        GOLDSEQ=("${up[@]}")
        for ((k = ${#up[@]} - 2; k > 0; k--)); do GOLDSEQ+=("${up[k]}"); done
        GOLD_DIV=2
    else
        for c in "${GOLD256[@]}"; do GOLDSEQ+=("38;5;$c"); done
        GOLD_DIV=4
    fi
}
# The splash is drawn by a background process so it keeps moving while the main
# shell collects facts and runs checks. The main shell passes progress via SPL_FILE.
splash_set() {
    local n=${#TICKER[@]} s=0
    ((n > 4)) && s=$((n - 4))
    printf '%s\n' "$SCAN_STAGE" "$SCAN_I" "$SCAN_LABEL" "${TICKER[@]:s}" >"$SPL_FILE"
}
splash_fact() { SCAN_LABEL="Collecting system facts · $1"; splash_set; }
splash_bg_start() {
    splash_bg_stop
    (
        SPL_CHILD=1
        trap 'exit 0' TERM # bash finishes the current frame before it runs the trap
        while kill -0 $$ 2>/dev/null; do # stop by itself if the main script is gone
            splash_frame
            sleep 0.06
        done
    ) &
    SPL_BG_PID=$!
}
splash_bg_stop() {
    [[ -n $SPL_BG_PID ]] || return 0
    kill "$SPL_BG_PID" 2>/dev/null
    wait "$SPL_BG_PID" 2>/dev/null
    SPL_BG_PID=""
}
splash_frame() {
    local now=${EPOCHREALTIME/[.,]/} lw=${#LOGO[0]} x0 y0 r x ch o="" col last n=${#GOLDSEQ[@]} span ph k
    if ((SPL_CHILD)); then
        local st=()
        mapfile -t st 2>/dev/null <"$SPL_FILE"
        ((${#st[@]} >= 3)) && { SCAN_STAGE=${st[0]} SCAN_I=${st[1]} SCAN_LABEL=${st[2]}; TICKER=("${st[@]:3}"); }
    fi
    SPL_PHASE=$(((now - SPL_T0) / 60000)) # time-based, so every process draws the same frame
    span=$((n * GOLD_DIV)) ph=$((SPL_PHASE % span))
    x0=$(((COLS - lw) / 2 + 1)) y0=$((LINES / 2 - 8))
    ((y0 < 2)) && y0=2
    # logo: gold gradient with a highlight that sweeps left to right
    for ((r = 0; r < 5; r++)); do
        o+="${E}$((y0 + r));${x0}H"
        last=""
        for ((x = 0; x < lw; x++)); do
            ch=${LOGO[r]:x:1}
            if [[ $ch == " " ]]; then o+="${E}0;48;5;233m "; last=""; continue; fi
            col=${GOLDSEQ[((x + 2 * r + span - ph) / GOLD_DIV) % n]}
            [[ $col != "$last" ]] && o+="${E}0;${col};48;5;233m" && last=$col
            o+=$ch
        done
    done
    o+="${E}$((y0 + 5));${x0}H${E}0;38;5;94;48;5;233m${HLINE:0:lw}"
    local sub="C I S   H A R D E N I N G   ·   M I S S I O N   C O N T R O L"
    local shown=$((SPL_PHASE * 2))
    ((shown > ${#sub})) && shown=${#sub}
    fit "${sub:0:shown}" ${#sub}
    o+="${E}$((y0 + 7));$(((COLS - ${#sub}) / 2 + 1))H${E}0;1;38;5;230;48;5;233m$FIT"
    local info="v$APP_VERSION  ·  $HOSTNAME  ·  $OS_NAME  ·  $BENCHMARK"
    o+="${E}$((y0 + 9));$(((COLS - ${#info}) / 2 + 1))H${E}0;38;5;245;48;5;233m$info"
    local gw=50 gx lx spin=${SPIN[SPL_PHASE % 10]}
    gx=$(((COLS - gw - 7) / 2 + 1)) lx=$(((COLS - 70) / 2 + 1))
    if [[ $SCAN_STAGE == facts ]]; then
        # no percentage yet: a gold block sweeps back and forth along the track
        local seg=12 range p d m bar=""
        range=$((gw - seg)) p=$((SPL_PHASE * 2 % (2 * range)))
        ((p > range)) && p=$((2 * range - p))
        for ((k = 0; k < gw; k++)); do
            d=$((k - p))
            if ((d >= 0 && d < seg)); then
                m=$((d < seg - 1 - d ? d : seg - 1 - d))
                bar+="${E}0;38;5;${GOLDBAR[m * 2]};48;5;233m█"
            else
                bar+="${E}0;38;5;237;48;5;233m░"
            fi
        done
        o+="${E}$((y0 + 12));${gx}H$bar${E}0;48;5;233m     "
        # label: a highlight runs across the text and the dots count up
        local dots="..." txt len pos lab="" lc
        txt="$SCAN_LABEL ${dots:0:SPL_PHASE / 5 % 4}"
        len=${#SCAN_LABEL}
        fit "$txt" 66
        pos=$((SPL_PHASE * 2 % (len + 20) - 6))
        last=""
        for ((k = 0; k < 66; k++)); do
            d=$((k - pos))
            ((d < 0)) && d=$((-d))
            if ((d <= 1)); then lc="1;38;5;231"; elif ((d <= 3)); then lc="38;5;229"; else lc="38;5;179"; fi
            [[ $lc != "$last" ]] && lab+="${E}0;${lc};48;5;233m" && last=$lc
            lab+=${FIT:k:1}
        done
        o+="${E}$((y0 + 13));${lx}H${E}0;1;38;5;220;48;5;233m$spin  $lab${E}0;48;5;233m "
    else
        local GCOL=("${GOLDBAR[@]}") pct=0 pt # tui_gauge picks up this gold ramp
        ((NCTL)) && pct=$((SCAN_I * 100 / NCTL))
        tui_gauge "$pct" "$gw" 233
        printf -v pt '%3d' "$pct"
        o+="${E}$((y0 + 12));${gx}H$GAUGE${E}0;1;38;5;230;48;5;233m $pt%"
        fit "$SCAN_LABEL" 66
        o+="${E}$((y0 + 13));${lx}H${E}0;1;38;5;220;48;5;233m$spin  ${E}0;38;5;250;48;5;233m$FIT "
    fi
    local t
    k=0
    for t in "${TICKER[@]}"; do
        ((k >= 4)) && break
        fit "${t:2}" 66
        case ${t:0:1} in p) SG="✔" SGC=84 ;; f) SG="✘" SGC=203 ;; m) SG="◆" SGC=221 ;; r) SG="↻" SGC=87 ;; *) SG="○" SGC=242 ;; esac
        o+="${E}$((y0 + 15 + k));${lx}H${E}0;38;5;${SGC};48;5;233m  $SG ${E}0;38;5;$((240 + k * 3));48;5;233m$FIT"
        ((k++))
    done
    printf '%s' "$o"
}
tui_scan() { # full audit behind the animated splash
    printf '%s\e[2J' "${E}0;48;5;233m"
    build_logo
    build_gold
    [[ -n $SPL_FILE ]] || SPL_FILE=$(mktemp /tmp/cis-splash.XXXXXX)
    SPL_T0=${EPOCHREALTIME/[.,]/}
    SCAN_STAGE=facts SCAN_I=0 SCAN_LABEL="Collecting system facts" TICKER=()
    splash_set
    splash_bg_start
    ANIM_CB="" FACT_STEP_CB=splash_fact
    FS_SCANNED=0 FS_SCAN_PID=""
    # stdin is /dev/null for every check so no tool can ever wait on the terminal
    prepare_facts </dev/null
    FACT_STEP_CB=""
    while ((${EPOCHREALTIME/[.,]/} - SPL_T0 < 1200000)); do sleep 0.05; done # let the intro play
    SCAN_STAGE=scan
    local i st n s
    for ((i = 0; i < NCTL; i++)); do
        SCAN_I=$i SCAN_LABEL="${C_ID[i]}  ${C_TITLE[i]}"
        splash_set
        audit_one "$i" </dev/null
        st=${C_STATUS[i]}
        case $st in pass) st=p ;; fail) st=f ;; manual) st=m ;; na) st=n ;; pend) st=r ;; *) st=n ;; esac
        TICKER+=("$st ${C_ID[i]}  ${C_TITLE[i]}")
    done
    splash_bg_stop
    n=${#TICKER[@]} s=0
    ((n > 4)) && s=$((n - 4))
    TICKER=("${TICKER[@]:s}")
    SCAN_STAGE=scan SCAN_I=$NCTL SCAN_LABEL="Scan complete"
    splash_frame
    sleep 0.35
    compute_score
}
animate_score() { # from → to
    local a=$1 b=$2 s k
    ((COLS < 100 || LINES < 28)) && { SCORE_SHOWN=$b; return; }
    for ((k = 1; k <= 16; k++)); do
        SCORE_SHOWN=$((a + (b - a) * k / 16))
        draw_main
        sleep 0.03
    done
    SCORE_SHOWN=$b
}

# ---- run screen (apply / dry run) -------------------------------------------------------
RUN_ST=() RUN_TM=() RUN_T0=0 RUN_CUR=0 RUN_TITLE="" RUN_PHASE=""
draw_run() {
    ((COLS < 100 || LINES < 28)) && { draw_too_small; return; }
    ((HDR_COLS == COLS)) || build_header
    local o="${E}?25l${E}1;1H$HDR" n=${#RUN_IDS[@]} done_n=0 k lw=$((COLS * 55 / 100)) rw h el pct
    rw=$((COLS - lw - 3)) h=$((LINES - 7))
    for ((k = 0; k < n; k++)); do [[ ${RUN_ST[k]} == @(ok|err|plan) ]] && ((done_n++)); done
    pct=$((n ? done_n * 100 / n : 100))
    [[ $RUN_PHASE == done ]] && pct=100
    el=$(((${EPOCHREALTIME/[.,]/} - RUN_T0) / 1000000))
    tui_gauge "$pct" 30
    fit " $RUN_TITLE" $((COLS - 42))
    o+="${E}2;1H${E}0;1;38;5;${P_ACC};48;5;${P_BG2}m$FIT${E}0;38;5;${P_DIM};48;5;${P_BG2}m$(printf '%02d:%02d ' $((el / 60)) $((el % 60)))$GAUGE${E}0;1;38;5;231;48;5;${P_BG2}m $(printf '%3d' "$pct")% "
    local tl=" TASKS " ll=" LIVE LOG "
    o+="${E}3;1H${E}0;38;5;${P_BORDER};48;5;${P_BG}m╭─${E}0;1;38;5;${P_ACC};48;5;${P_BG}m$tl${E}0;38;5;${P_BORDER};48;5;${P_BG}m${HLINE:0:lw-${#tl}-1}┬─${E}0;1;38;5;117;48;5;${P_BG}m$ll${E}0;38;5;${P_BORDER};48;5;${P_BG}m${HLINE:0:rw-${#ll}-1}╮"
    local first=$((RUN_CUR - h / 2))
    ((first > n - h)) && first=$((n - h))
    ((first < 0)) && first=0
    local logl=()
    mapfile -t logl < <(tail -n "$h" "$RUN_LOG" 2>/dev/null | tr -d '\r' | expand | cut -c1-$((rw - 2)))
    local vb="${E}0;38;5;${P_BORDER};48;5;${P_BG}m│" g gc tm
    for ((k = 0; k < h; k++)); do
        local t=$((first + k)) tlx="${N0}${SPACES:0:lw}"
        if ((t < n)); then
            case ${RUN_ST[t]} in
                ok) g="✔" gc=84 ;; err) g="✘" gc=203 ;; plan) g="◇" gc=141 ;;
                run) g=${SPIN[(${EPOCHREALTIME/[.,]/} / 80000) % 10]} gc=87 ;; *) g="○" gc=240 ;;
            esac
            tm=${RUN_TM[t]:-}
            [[ ${RUN_ST[t]} == run ]] && tm="$(((${EPOCHREALTIME/[.,]/} - RUN_TS) / 100000))"
            [[ -n $tm ]] && tm="$((tm / 10)).$((tm % 10))s"
            fit "${RUN_IDS[t]}" 10
            local idt=$FIT
            fit "${RUN_TITLES[t]}" $((lw - 21))
            local rb=$P_BG
            [[ ${RUN_ST[t]} == run ]] && rb=$P_SEL
            local tmf
            printf -v tmf '%7s ' "$tm"
            tlx="${E}0;48;5;${rb}m ${E}0;1;38;5;${gc};48;5;${rb}m$g ${E}0;38;5;${P_DIM};48;5;${rb}m$idt${E}0;38;5;${P_TXT};48;5;${rb}m$FIT${E}0;38;5;${P_DIM};48;5;${rb}m$tmf"
        fi
        fit "${logl[k]:-}" $((rw - 1))
        o+="${E}$((k + 4));1H$vb$tlx$vb${E}0;38;5;246;48;5;${P_BG}m ${FIT}$vb"
    done
    o+="${E}$((h + 4));1H${E}0;38;5;${P_BORDER};48;5;${P_BG}m╰${HLINE:0:lw}┴${HLINE:0:rw}╯"
    local foot=" ${RUN_PHASE_TXT:-}"
    fit "$foot" "$COLS"
    o+="${E}$((LINES - 2));1H${E}0;38;5;117;48;5;${P_BG2}m$FIT"
    fit " backups → ${RUN_DIR}   ·   log → $RUN_LOG" "$COLS"
    ((DRY_RUN)) && fit " dry run: nothing on this system is being changed" "$COLS"
    o+="${E}$((LINES - 1));1H${E}0;38;5;${P_DIM};48;5;${P_BG2}m$FIT"
    o+="${E}${LINES};1H${E}0;38;5;${P_DIM};48;5;233m${SPACES:0:COLS}"
    printf '%s' "$o"
}
run_wait() { # pid
    local pid=$1
    while kill -0 "$pid" 2>/dev/null; do
        draw_run
        read_key 0.08
        [[ $KEY == TIMEOUT ]] || true
    done
    wait "$pid"
}
RUN_IDS=() RUN_TITLES=() RUN_PKGS=() RUN_NOSNAP=0
run_task() { # mode index — one task of a run (called in a subshell)
    case $1 in
        apply | dry) apply_one "${SEL_ORDER[$2]}" ;;
        undo) undo_one "${SEL_ORDER[$2]}" ;;
        pkgadd) PLAN_SEQ=$2; pkg_reinstall "${RUN_PKGS[$2]}" ;;
        pkgrm) PLAN_SEQ=$2; pkg_uninstall "${RUN_PKGS[$2]}" ;;
    esac
}
# run_ui MODE [preview] — MODE: apply | dry (controls in SEL_ORDER) · undo (SEL_ORDER) · pkgadd | pkgrm (RUN_PKGS)
run_ui() {
    local mode=$1 preview=${2:-0} n k i rc before=$SCORE what verb lynis_dir=""
    DRY_RUN=0
    [[ $mode == dry || $preview == 1 ]] && DRY_RUN=1
    RUN_IDS=() RUN_TITLES=()
    case $mode in
        pkgadd | pkgrm) for k in "${!RUN_PKGS[@]}"; do RUN_IDS[k]="package" RUN_TITLES[k]=${RUN_PKGS[k]}; done ;;
        *) for k in "${!SEL_ORDER[@]}"; do i=${SEL_ORDER[k]}; RUN_IDS[k]=${C_ID[i]} RUN_TITLES[k]=${C_TITLE[i]}; done ;;
    esac
    n=${#RUN_IDS[@]}
    new_run
    RUN_ST=() RUN_TM=() RUN_PHASE=run REBOOT_NEEDED=0 RUN_CUR=0 SNAPSHOT=""
    for ((k = 0; k < n; k++)); do RUN_ST[k]=wait; done
    case $mode in
        dry) RUN_TITLE="◇ DRY RUN · planning $n control(s) — nothing will be changed" what="Dry run" verb="planned" ;;
        apply) RUN_TITLE="✦ APPLYING $n CONTROL(S)" what="Apply" verb="applied" ;;
        undo) RUN_TITLE="↺ UNDOING $n SETTING(S)" what="Undo" verb="undone" ;;
        pkgadd) RUN_TITLE="↻ REINSTALLING $n PACKAGE(S)" what="Reinstall" verb="reinstalled" ;;
        pkgrm) RUN_TITLE="✕ REMOVING $n PACKAGE(S)" what="Remove" verb="removed" ;;
    esac
    if ((DRY_RUN)) && [[ $mode != dry ]]; then RUN_TITLE="◇ PREVIEW · ${RUN_TITLE#* } — nothing will be changed" what+=" preview" verb="planned"; fi
    RUN_T0=${EPOCHREALTIME/[.,]/}
    printf '%s\e[2J' "$N0"
    if [[ $mode == apply && $DRY_RUN == 0 && $RUN_NOSNAP == 0 ]]; then # all of /etc, before anything changes
        RUN_PHASE_TXT="Saving a snapshot of /etc to $SNAP_DIR …"
        (take_snapshot; echo "$SNAPSHOT" >"$RUN_DIR/snapshot") </dev/null >>"$RUN_LOG" 2>&1 &
        run_wait $!
        SNAPSHOT=$(cat "$RUN_DIR/snapshot" 2>/dev/null)
    fi
    if [[ $mode == apply && $DRY_RUN == 0 ]]; then lynis_offer before tui; fi
    for ((k = 0; k < n; k++)); do
        RUN_CUR=$k RUN_ST[k]=run RUN_TS=${EPOCHREALTIME/[.,]/}
        RUN_PHASE_TXT="${SPIN[0]} ${RUN_IDS[k]}  ${RUN_TITLES[k]}"
        (run_task "$mode" "$k") </dev/null >>"$RUN_LOG" 2>&1 &
        run_wait $!
        rc=$?
        RUN_TM[k]=$(((${EPOCHREALTIME/[.,]/} - RUN_TS) / 100000))
        if ((rc)); then RUN_ST[k]=err; elif ((DRY_RUN)); then RUN_ST[k]=plan; else RUN_ST[k]=ok; fi
        if ((!DRY_RUN)); then
            load_pkgs
            if [[ $mode == undo && $rc == 0 ]]; then # the value you had set for it goes with the setting
                for i in "${!OVR[@]}"; do [[ $i == "${RUN_IDS[k]}:"* ]] && unset "OVR[$i]"; done
            fi
            if [[ $mode == pkgrm && $rc == 0 ]]; then
                for i in "${!OVR[@]}"; do [[ -d $CHG_DIR/${i%%:*} ]] || { pkg_dep_match "${RUN_PKGS[k]}" "${i%%:*}" && unset "OVR[$i]"; }; done
            fi
        fi
    done
    RUN_PHASE_TXT="Activating changes: initramfs · GRUB · sshd (validated) · auditd · journald"
    (finalize_run; echo "$REBOOT_NEEDED" >"$RUN_DIR/reboot") </dev/null >>"$RUN_LOG" 2>&1 &
    run_wait $!
    REBOOT_NEEDED=$(cat "$RUN_DIR/reboot" 2>/dev/null || echo 0)
    if [[ $mode == apply && $DRY_RUN == 0 ]]; then
        lynis_offer after tui
        commit_journals
    fi
    combined_plan >"$RUN_DIR/report.txt"
    [[ -n $lynis_dir ]] && printf '\nLynis results: %s/summary.txt\n' "$lynis_dir" >>"$RUN_DIR/report.txt"
    local ok=0 err=0 failed="" first_err=-1
    for ((k = 0; k < n; k++)); do
        if [[ ${RUN_ST[k]} == err ]]; then
            ((err++))
            ((first_err < 0)) && first_err=$k
            ((err <= 6)) && failed+=$'\n'"!  ✘ ${RUN_IDS[k]}  ${RUN_TITLES[k]}"
        else
            ((ok++))
        fi
    done
    ((err > 6)) && failed+=$'\n'"!    … and $((err - 6)) more"
    ((first_err >= 0)) && RUN_CUR=$first_err # keep a failed task in view behind the dialog
    if ((!DRY_RUN)); then
        RUN_PHASE_TXT="Verifying: re-running all checks…"
        draw_run
        ANIM_CB=run_tick
        FS_SCANNED=0 FS_SCAN_PID=""
        prepare_facts </dev/null
        for ((i = 0; i < NCTL; i++)); do audit_one "$i" </dev/null; ((i % 10)) || draw_run; done
        ANIM_CB=""
        compute_score
        case $mode in
            apply) history_add apply "$ok" "$err" "$before" "$SCORE" "$n control(s)" ;;
            undo) history_add undo "$ok" "$err" "$before" "$SCORE" "undo $(IFS=,; echo "${RUN_IDS[*]}")" ;;
            pkgadd) history_add package "$ok" "$err" 0 0 "reinstall ${RUN_PKGS[*]}" ;;
            pkgrm) history_add package "$ok" "$err" 0 0 "remove ${RUN_PKGS[*]}" ;;
        esac
    fi
    RUN_PHASE=done
    local summary mark='+'
    ((err)) && mark='!'
    if ((DRY_RUN)); then
        summary="#$what complete"$'\n'"$mark$ok $verb · $err with problems"
        if ((err)); then
            summary+=$'\n'$'\n'"Could not be planned:$failed"$'\n'$'\n'"~The plan lists these first, with the reason. Press n in the plan to jump between them."
        else
            summary+=$'\n'"~Open the plan to see every file diff and command."
        fi
    else
        case $mode in
            apply) summary="#Hardening complete"$'\n'"$mark$ok applied · $err failed   ·   score $before% → $SCORE%" ;;
            undo) summary="#Undo complete"$'\n'"$mark$ok undone · $err failed   ·   score $before% → $SCORE%" ;;
            *) summary="#$what complete"$'\n'"$mark$ok $verb · $err failed" ;;
        esac
        ((err)) && summary+=$'\n'$'\n'"Failed:$failed"$'\n'"~The report lists these first, with the reason (n jumps between them)."$'\n'
        if [[ $mode == apply ]]; then
            [[ -n $SNAPSHOT ]] && summary+=$'\n'"~Snapshot of /etc: ${SNAPSHOT##*/}"
            summary+=$'\n'"~Run $RUN_ID · Restore puts things back"$'\n'"~Change adjusts or undoes single settings"
        fi
        ((REBOOT_NEEDED)) && summary+=$'\n'"!↻ Reboot to finish (kernel modules / boot parameters)."
        [[ -n ${SSH_CONNECTION:-} ]] && summary+=$'\n'"!Test a NEW SSH login before closing this session."
    fi
    RUN_PHASE_TXT="Done."
    draw_run
    local vb="View report" vt="$what report"
    ((DRY_RUN)) && vb="View plan" vt="$what plan"
    while true; do
        dialog "$what finished" "$([[ $err -gt 0 ]] && echo 203 || echo 84)" "$summary" "$vb|Back" 0
        if ((DLG == 0)); then viewer "$vt · $RUN_ID" "$RUN_DIR/report.txt"; draw_run; else break; fi
    done
    if ((DRY_RUN)); then
        rm -rf "$RUN_DIR"
        DRY_RUN=0
        return 0
    fi
    set_buttons
    default_select
    if [[ $mode == undo ]]; then for k in "${!SEL_ORDER[@]}"; do C_SEL[${SEL_ORDER[k]}]=0; done; fi # you just undid these on purpose
    rebuild_rows
    animate_score "$before" "$SCORE"
}
run_tick() { draw_run; sleep 0.05; }

# ---- actions ---------------------------------------------------------------------------
disk_flash() { # low disk space is worth more than the usual status line
    ((${#DISK_LOW[@]})) || return 0
    local IFS=,
    flash "⚠ Low disk space: ${DISK_LOW[*]} — see Disk space under 6 Logging & Auditing (press / and type 6.4)"
    MSG=${MSG//,/, }
}
action_audit() {
    local before=$SCORE
    tui_scan
    default_select
    rebuild_rows
    animate_score "$before" "$SCORE"
    flash "Audit complete · $CNT_FAIL failing, $CNT_MAN to review"
    disk_flash
}
action_dry() {
    count_selected
    ((NSEL)) || { flash "Nothing selected — use Space to select controls"; return; }
    selected_in_order
    run_ui dry
}
suggest_ports() {
    local ssh=" $(ssh_ports_all) " p out=()
    while read -r p; do [[ $ssh == *" ${p%%/*} "* ]] || out+=("$p"); done < <(ss -tulnH 2>/dev/null |
        awk '{split($5,a,":"); port=a[length(a)]; addr=substr($5,1,length($5)-length(port)-1); if (addr !~ /^(127\.|\[::1\]|::1)/ && port < 32768) print port "/" $1}' | sort -u)
    local IFS=,
    echo "${out[*]}"
}
settings_sig() { echo "$ADMIN_EMAIL|$EXTRA_PORTS|$SSH_GROUP|$UFW_OUTGOING|$ADMIN_USER|$LOG_MODE|$LOG_JOURNAL_MB|$LOG_DAYS|$LOG_FREQ|$LOG_KEEP|$AUDIT_LOG_POLICY|$AUDIT_LOG_MB|$REMOTE_LOG|$REMOTE_LOG_HOST|$REMOTE_LOG_PORT|$REMOTE_LOG_PROTO"; }
remote_label() { if [[ $REMOTE_LOG == on ]]; then echo "on → $(remote_target)"; else echo "off"; fi; }
log_label() { # → LOGL
    log_plan_summary
    if [[ $LOG_MODE == auto ]]; then LOGL="automatic: $LPS" LOGS="automatic · $LPS_SHORT"
    else LOGL="manual: $LPS" LOGS="manual · $LPS_SHORT"; fi
}
action_apply() {
    local w
    count_selected
    ((NSEL)) || { flash "Nothing selected — use Space to select controls"; return; }
    if ((!OS_SUPPORTED && !FORCE)); then dialog "Unsupported OS" 203 "!$OS_NAME is not a supported target."$'\n'"Audit and dry run work; restart with --force to apply anyway." "OK"; return; fi
    if in_container && ((!FORCE)); then dialog "Container detected" 203 "!This looks like a container ($VIRT)."$'\n'"Harden the host instead, or restart with --force." "OK"; return; fi
    local i risky="" nr=0 fw=0
    for ((i = 0; i < NCTL; i++)); do
        ((C_SEL[i])) || continue
        [[ ${C_SEC[i]} == 4 ]] && fw=1
        [[ -n ${C_RISK[i]} ]] && { ((nr < 8)) && risky+=$'\n'"!  ⚠ ${C_ID[i]}  ${C_RISK[i]}"; ((nr++)); }
    done
    ((nr > 8)) && risky+=$'\n'"!    … and $((nr - 8)) more"
    local sug=""
    ((fw)) && [[ -z $EXTRA_PORTS ]] && sug=$(suggest_ports)
    # Settings never touched: show them once so the defaults are a decision, not an accident.
    if ((!SETTINGS_REVIEWED && !SETTINGS_TOUCHED && !SETTINGS_SAVED)) && [[ $(settings_sig) == "$SETTINGS_SIG0" ]]; then
        local sb="#Your settings are still the defaults"$'\n'"~The controls you apply will use these. Check them once before going on."$'\n'
        sb+=$'\n'"Admin e-mail ........... $ADMIN_EMAIL"
        sb+=$'\n'"Extra firewall ports ... ${EXTRA_PORTS:-none}  (SSH is always allowed)"
        [[ -n $sug ]] && sb+=$'\n'"!   listening now without a rule: $sug"
        sb+=$'\n'"SSH allow group ........ $SSH_GROUP"
        sb+=$'\n'"Firewall outgoing ...... $UFW_OUTGOING"
        if [[ -n $ADMIN_USER ]]; then sb+=$'\n'"Admin account .......... $ADMIN_USER"
        else sb+=$'\n'"!Admin account .......... none — SSH group and lock-out checks need one"; fi
        log_label
        sb+=$'\n'"Log rotation ........... $LOGS"
        sb+=$'\n'"Remote logging ......... $(remote_label)"
        dialog "Settings check" 215 "$sb" "Cancel|Change settings|Continue" 2
        case $DLG in
            2) SETTINGS_REVIEWED=1 ;;
            1)
                SETTINGS_REVIEWED=1
                action_settings
                sug=""
                ((fw)) && [[ -z $EXTRA_PORTS ]] && sug=$(suggest_ports) ;;
            *) draw_main; return ;;
        esac
        draw_main
    fi
    if [[ -n $sug ]]; then
        if input_dialog "Firewall ports" "These ports are listening. Open them in the firewall? Edit the list, blank for none:" "$sug"; then
            if valid_ports "$INPUT"; then EXTRA_PORTS=$INPUT; else dialog "Invalid ports" 203 "!'$INPUT' is not a valid port list." "OK"; return; fi
        else
            draw_main; return
        fi
        draw_main
    fi
    removal_list
    if [[ -n $REMOVALS ]]; then
        local rb="#These packages will be removed" rdef=2
        wrap "$REMOVALS" 72
        for w in "${WRAP[@]:0:6}"; do rb+=$'\n'"  $w"; done
        rb+=$'\n'$'\n'"Keep settings:      configuration and data stay on disk, so a"$'\n'"                    reinstall brings the service back as it was."
        rb+=$'\n'"Remove permanently: configuration and data are deleted too."
        rb+=$'\n'$'\n'"~Either way they can be reinstalled later from Restore → Packages."
        [[ $PKG_REMOVAL == purge ]] && rdef=1
        dialog "Package removal" 215 "$rb" "Cancel|Remove permanently|Keep settings" "$rdef"
        case $DLG in
            2) PKG_REMOVAL=keep ;;
            1) PKG_REMOVAL=purge ;;
            *) draw_main; return ;;
        esac
        draw_main
    fi
    local body="#Apply $NSEL control(s) to $HOSTNAME?"$'\n'"~All of /etc is saved to $SNAP_DIR before anything changes."$'\n'"~Afterwards: Restore puts things back, Change adjusts or undoes single settings." w
    if [[ -n $REMOVALS ]]; then
        if [[ $PKG_REMOVAL == purge ]]; then body+=$'\n'$'\n'"!Packages are removed permanently (configuration and data deleted)."
        else body+=$'\n'$'\n'"Packages are removed, their configuration and data are kept."; fi
    fi
    space_preflight
    if ((${#SPACE_WARN[@]})); then
        body+=$'\n'$'\n'"Disk space:"
        for w in "${SPACE_WARN[@]:0:5}"; do body+=$'\n'"!  ⚠ ${w:0:84}"; done
    fi
    ((nr)) && body+=$'\n'$'\n'"Controls with side effects:$risky"
    [[ -n ${SSH_CONNECTION:-} ]] && body+=$'\n'$'\n'"!You are on SSH: keep this session open until a new login works."
    dialog "Confirm apply" "$P_ACC" "$body" "Cancel|Dry run first|Apply now" 1
    case $DLG in
        1) selected_in_order; run_ui dry ;;
        2) selected_in_order; run_ui apply ;;
    esac
}
profile_counts() { # level type → PC_ALL PC_FAIL (CIS checks in that profile / failing on this host)
    local PROFILE_LVL=$1 PROFILE_TYPE=$2 i # in_profile reads these
    PC_ALL=0 PC_FAIL=0
    for ((i = 0; i < NCTL; i++)); do
        is_extra "$i" && continue
        in_profile "$i" || continue
        ((PC_ALL++))
        [[ ${C_STATUS[i]} == fail ]] && ((PC_FAIL++))
    done
    return 0
}
PROFILE_ABOUT=(
    "Essential hardening for servers. Practical settings that shrink the attack surface with little or no effect on normal services. The recommended starting point for most hosts."
    "Level 1 plus defence in depth for high-security servers: the full auditd rule set, AppArmor in enforce mode, more kernel modules disabled, the graphical stack removed. Can restrict functionality, so dry-run and test first."
    "Essential hardening for desktops and laptops. Same base as Level 1 Server, but keeps what a desktop needs: the graphical interface, Wi-Fi, Bluetooth, printing, USB drives and SSH forwarding."
    "Level 1 Workstation plus defence in depth for machines that handle sensitive data: full auditing, and USB storage, Wi-Fi, Bluetooth, printing and automounting are switched off. Expect to lose some convenience."
)
action_profile() {
    local items=("Level 1 · Server" "Level 2 · Server" "Level 1 · Workstation" "Level 2 · Workstation") k lv ty
    LIST_DEFAULT=$((PROFILE_LVL - 1))
    [[ $PROFILE_TYPE == W ]] && LIST_DEFAULT=$((PROFILE_LVL + 1))
    LIST_DESC=("${PROFILE_ABOUT[@]}") LIST_NOTE=()
    for k in 0 1 2 3; do
        lv=$((k % 2 + 1)) ty=S
        ((k > 1)) && ty=W
        profile_counts "$lv" "$ty"
        LIST_NOTE[k]="$PC_ALL checks · $PC_FAIL failing on this host"
        ((k == LIST_DEFAULT)) && items[k]+="   (current)"
    done
    list_dialog "CIS profile" "${items[@]}" || return
    items[LIST]=${items[LIST]%   (current)}
    case $LIST in 0) PROFILE_LVL=1 PROFILE_TYPE=S ;; 1) PROFILE_LVL=2 PROFILE_TYPE=S ;; 2) PROFILE_LVL=1 PROFILE_TYPE=W ;; 3) PROFILE_LVL=2 PROFILE_TYPE=W ;; esac
    local before=$SCORE_SHOWN
    compute_score
    default_select
    rebuild_rows
    animate_score "$before" "$SCORE"
    flash "Profile: ${items[LIST]} — selection reset to its failing controls"
}
# ---- admin account picker ------------------------------------------------------------
ADM_USERS=()
declare -A ADM_WHY=()
adm_add() { # user reason
    getent passwd "$1" >/dev/null 2>&1 || return 0
    [[ -n ${ADM_WHY[$1]+x} ]] || { ADM_USERS+=("$1"); ADM_WHY[$1]=""; }
    [[ ", ${ADM_WHY[$1]}, " == *", $2, "* ]] || ADM_WHY[$1]=${ADM_WHY[$1]:+${ADM_WHY[$1]}, }$2
}
group_members() { # group → member names, including accounts that have it as primary group
    local ent gid
    ent=$(getent group "$1" 2>/dev/null) || return 0
    gid=$(cut -d: -f3 <<<"$ent")
    {
        cut -d: -f4 <<<"$ent" | tr ',' '\n'
        awk -F: -v g="$gid" '$4==g{print $1}' /etc/passwd
    } | grep -v '^$' | sort -u
}
admin_candidates() { # every account with root privileges → ADM_USERS, ADM_WHY
    ADM_USERS=() ADM_WHY=()
    local u g line tok f
    while read -r u; do adm_add "$u" "UID 0"; done < <(awk -F: '$3==0{print $1}' /etc/passwd)
    for g in sudo wheel admin; do
        while read -r u; do adm_add "$u" "$g group"; done < <(group_members "$g")
    done
    # accounts and groups named in sudoers rules
    while IFS= read -r f; do
        [[ -r $f ]] || continue
        while IFS= read -r line; do
            line=${line%%#*}
            [[ $line =~ ^[[:space:]]*(%?[A-Za-z0-9_.-]+)[[:space:]]+[^=]+= ]] || continue
            tok=${BASH_REMATCH[1]}
            case $tok in Defaults* | *_Alias | root | %sudo | %wheel | %admin) continue ;; esac
            if [[ $tok == %* ]]; then
                while read -r u; do adm_add "$u" "sudoers: $tok"; done < <(group_members "${tok#%}")
            elif [[ $tok != "${tok^^}" ]]; then # skips ALL and alias names
                adm_add "$tok" "sudoers rule"
            fi
        done <"$f"
    done < <(sudo_files)
}
action_admin() {
    admin_candidates </dev/null
    local items=() u home shell pw key shells label n=0 usable=()
    shells=" $(valid_shells | paste -sd' ') "
    LIST_DESC=() LIST_NOTE=() LIST_DEFAULT=0
    for u in "${ADM_USERS[@]}"; do
        ((n >= 12)) && break
        IFS=: read -r _ _ _ _ _ home shell < <(getent passwd "$u")
        case $(passwd -S "$u" 2>/dev/null | awk '{print $2}') in P) pw="set" ;; L) pw="locked" ;; NP) pw="EMPTY" ;; *) pw="unknown" ;; esac
        key="no"
        [[ -s $home/.ssh/authorized_keys ]] && key="yes"
        printf -v label '%-16s %s' "$u" "${ADM_WHY[$u]}"
        [[ $u == "${SUDO_USER:-}" ]] && label+="  (you)"
        [[ $u == "$ADMIN_USER" ]] && { label+="  ● current"; LIST_DEFAULT=$n; }
        items+=("$label")
        LIST_DESC[n]="Privileges: ${ADM_WHY[$u]}. Home $home · shell $shell · password $pw · SSH key $key. The admin account is kept in the SSH allow group and cron.allow, and is checked before root or SSH passwords are locked, so you cannot lock yourself out."
        if [[ $(id -u "$u") == 0 ]]; then
            LIST_NOTE[n]="root cannot be the admin account — choose a personal account"; usable[n]=0
        elif [[ $shells != *" $shell "* ]]; then
            LIST_NOTE[n]="No login shell — this account cannot log in, so it cannot be used"; usable[n]=0
        else
            LIST_NOTE[n]="Enter makes $u the admin account"; usable[n]=1
            [[ $pw != set && $key == no ]] && LIST_NOTE[n]+=" · warning: no password and no SSH key"
        fi
        ((n++))
    done
    if ((n == 0)); then
        dialog "Admin account" 203 "!No account with root privileges was found." "OK"
        return
    fi
    local title="Admin account · users with sudo, wheel or root rights"
    ((${#ADM_USERS[@]} > n)) && title+=" (first $n of ${#ADM_USERS[@]})"
    list_dialog "$title" "${items[@]}" || return
    u=${ADM_USERS[LIST]}
    if ((!usable[LIST])); then
        if [[ $(id -u "$u") == 0 ]]; then
            dialog "Admin account" 203 "!root cannot be the admin account."$'\n'"Pick a personal account from the list. If there is none, create one:"$'\n'"~  adduser NAME && usermod -aG sudo NAME" "OK"
        else
            dialog "Admin account" 203 "!$u has no login shell, so it cannot be used as the admin account." "OK"
        fi
        return
    fi
    ADMIN_USER=$u
    # 5.1.4 depends on the admin account: check it again
    local i
    for ((i = 0; i < NCTL; i++)); do [[ ${C_ID[i]} == 5.1.4 ]] && audit_one "$i" </dev/null; done
    flash "Admin account set to $u (${ADM_WHY[$u]})"
}
# ---- log rotation and remote logging settings ---------------------------------------------
reaudit_ids() { # re-check controls whose result depends on a setting that just changed
    local i id
    for ((i = 0; i < NCTL; i++)); do
        for id in "$@"; do [[ ${C_ID[i]} == "$id" ]] && audit_one "$i" </dev/null; done
    done
    return 0
}
log_to_manual() { # switch to manual, starting from the automatic values
    [[ $LOG_MODE == manual ]] && return 0
    log_plan
    LOG_MODE=manual LOG_JOURNAL_MB=$LP_JOURNAL_MB LOG_DAYS=$LP_DAYS LOG_FREQ=$LP_FREQ LOG_KEEP=$LP_KEEP AUDIT_LOG_MB=$LP_AUDIT_MB
    flash "Manual tuning on — starting from the automatic values"
}
ask_number() { # title prompt current min max → NUM (returns 1 if cancelled or invalid)
    input_dialog "$1" "$2 ($4-$5):" "$3" || return 1
    if [[ $INPUT =~ ^[0-9]+$ ]] && ((INPUT >= $4 && INPUT <= $5)); then NUM=$INPUT; return 0; fi
    flash "Enter a number from $4 to $5"
    return 1
}
action_logrotation() {
    local items hj ha fsh am
    while true; do
        log_plan_summary
        mb_h "$LP_JOURNAL_MB"; hj=$MBH
        mb_h "$LP_AUDIT_MB"; ha=$MBH
        mb_h "$LP_FS_MB"; fsh=$MBH
        am=""
        [[ $LOG_MODE == auto ]] && am="  (auto)"
        items=("Mode ................. $([[ $LOG_MODE == auto ]] && echo "Automatic — sized to your disk" || echo "Manual — your values")"
            "Journal size limit ... $hj$am"
            "Journal kept for ..... $LP_DAYS days$am"
            "Rotate log files ..... $LP_FREQ$am"
            "Rotated copies kept .. $LP_KEEP$am"
            "Audit logs ........... $([[ $AUDIT_LOG_POLICY == keep ]] && echo "keep all (CIS Level 2)" || echo "rotate, cap the size")"
            "Audit log budget ..... $([[ $AUDIT_LOG_POLICY == keep ]] && echo "not used while all are kept" || echo "$ha$am")"
            "Back")
        LIST_DESC=(
            "Automatic picks every value below from the size of the partition that holds /var/log ($fsh here), so logs cannot fill it. Manual lets you set each value yourself. Changing a value switches to manual."
            "The systemd journal deletes its oldest entries once it reaches this size. Bigger keeps more history; smaller protects a small disk."
            "Journal entries older than this are deleted even if there is room."
            "How often log files under /var/log (syslog, auth.log, the sudo log) start a new file. A file also rotates early if it grows past the size cap."
            "How many old, compressed copies of each log file are kept before the oldest is deleted."
            "Keep all: audit logs are never deleted (what CIS Level 2 asks) — they grow until the disk-space actions fire, so the partition must be large. Rotate: the oldest audit logs are overwritten to stay inside the budget; safer on small disks, but CIS 6.2.2.1 will show as failing."
            "Total space audit logs may use when they rotate. Split into files of equal size."
            "Return to Settings. Apply control 6.4.8 to put these values in place.")
        LIST_NOTE=("" "" "" "" "" "" "" "")
        LIST_NOTE[0]="Now: $LPS"
        draw_main
        list_dialog "Log rotation" "${items[@]}" || break
        case $LIST in
            0) if [[ $LOG_MODE == auto ]]; then log_to_manual; else LOG_MODE=auto; flash "Automatic tuning — values follow your disk size"; fi ;;
            1) ask_number "Journal size limit" "Megabytes the journal may use" "$LP_JOURNAL_MB" 16 102400 && { log_to_manual; LOG_JOURNAL_MB=$NUM; } ;;
            2) ask_number "Journal retention" "Days to keep journal entries" "$LP_DAYS" 1 3650 && { log_to_manual; LOG_DAYS=$NUM; } ;;
            3)
                LIST_DEFAULT=1
                [[ $LP_FREQ == daily ]] && LIST_DEFAULT=0
                [[ $LP_FREQ == monthly ]] && LIST_DEFAULT=2
                draw_main
                if list_dialog "Rotate log files" "daily" "weekly" "monthly"; then
                    log_to_manual
                    case $LIST in 0) LOG_FREQ=daily ;; 1) LOG_FREQ=weekly ;; 2) LOG_FREQ=monthly ;; esac
                fi ;;
            4) ask_number "Rotated copies kept" "Old copies of each log file to keep" "$LP_KEEP" 1 366 && { log_to_manual; LOG_KEEP=$NUM; } ;;
            5) if [[ $AUDIT_LOG_POLICY == keep ]]; then AUDIT_LOG_POLICY=rotate; flash "Audit logs will rotate — CIS 6.2.2.1 will show as failing"
                else AUDIT_LOG_POLICY=keep; flash "Audit logs are all kept (CIS Level 2)"; fi ;;
            6) if [[ $AUDIT_LOG_POLICY == keep ]]; then flash "Set Audit logs to rotate first"
                else ask_number "Audit log budget" "Megabytes audit logs may use in total" "$LP_AUDIT_MB" 16 102400 && { log_to_manual; AUDIT_LOG_MB=$NUM; }; fi ;;
            *) break ;;
        esac
    done
    reaudit_ids 6.4.8 6.2.2.1
}
action_remote_log() {
    local items
    while true; do
        items=("Remote logging ....... $([[ $REMOTE_LOG == on ]] && echo "ON" || echo "off")"
            "Log server ........... ${REMOTE_LOG_HOST:-(not set)}"
            "Port ................. $REMOTE_LOG_PORT"
            "Protocol ............. $REMOTE_LOG_PROTO"
            "Back")
        LIST_DESC=(
            "On: a copy of every log message is sent to your log server, so the evidence survives even if this machine is compromised or its disk fills. Off: logs stay on this machine only. Press Enter to switch."
            "Host name or IP address of the log server (a syslog receiver such as rsyslog, syslog-ng, Graylog or a SIEM)."
            "Port the log server listens on. Usual values: 514 for tcp and udp, 6514 for tls."
            "tcp: reliable, unencrypted. udp: unencrypted and messages can be lost. tls: encrypted; the server needs a certificate for its host name from a CA this machine trusts."
            "Return to Settings. Apply control 6.4.9 to switch forwarding on or off.")
        LIST_NOTE=("" "" "" "" "")
        [[ $REMOTE_LOG == on && $REMOTE_LOG_PROTO != tls ]] && LIST_NOTE[3]="Warning: $REMOTE_LOG_PROTO sends logs unencrypted — trusted networks only"
        draw_main
        list_dialog "Remote logging" "${items[@]}" || break
        case $LIST in
            0)
                if [[ $REMOTE_LOG == on ]]; then REMOTE_LOG=off; flash "Remote logging off — apply 6.4.9 to stop forwarding"
                elif [[ -z $REMOTE_LOG_HOST ]]; then
                    if input_dialog "Log server" "Host name or IP address of your log server:" ""; then
                        if valid_host "$INPUT"; then REMOTE_LOG_HOST=$INPUT REMOTE_LOG=on; flash "Remote logging on — apply 6.4.9 to start forwarding"
                        else flash "Not a valid host name or IP address"; fi
                    fi
                else REMOTE_LOG=on; flash "Remote logging on — apply 6.4.9 to start forwarding"; fi ;;
            1) input_dialog "Log server" "Host name or IP address of your log server:" "$REMOTE_LOG_HOST" &&
                { if valid_host "$INPUT"; then REMOTE_LOG_HOST=$INPUT; else flash "Not a valid host name or IP address"; fi; } ;;
            2) ask_number "Port" "Port of the log server" "$REMOTE_LOG_PORT" 1 65535 && REMOTE_LOG_PORT=$NUM ;;
            3)
                LIST_DEFAULT=0
                [[ $REMOTE_LOG_PROTO == udp ]] && LIST_DEFAULT=1
                [[ $REMOTE_LOG_PROTO == tls ]] && LIST_DEFAULT=2
                draw_main
                if list_dialog "Protocol" "tcp   reliable, unencrypted" "udp   unencrypted, can lose messages" "tls   encrypted (needs a trusted server certificate)"; then
                    local old=$REMOTE_LOG_PROTO
                    case $LIST in 0) REMOTE_LOG_PROTO=tcp ;; 1) REMOTE_LOG_PROTO=udp ;; 2) REMOTE_LOG_PROTO=tls ;; esac
                    # follow the usual port unless the user chose their own
                    if [[ $REMOTE_LOG_PROTO == tls && $REMOTE_LOG_PORT == 514 ]]; then REMOTE_LOG_PORT=6514
                    elif [[ $REMOTE_LOG_PROTO != tls && $old == tls && $REMOTE_LOG_PORT == 6514 ]]; then REMOTE_LOG_PORT=514; fi
                fi ;;
            *) break ;;
        esac
    done
    reaudit_ids 6.4.9
}
action_settings() {
    local items
    while true; do
        log_label
        items=("Admin e-mail ........ $ADMIN_EMAIL" "Extra UFW ports ..... ${EXTRA_PORTS:-none}" "SSH allow group ..... $SSH_GROUP"
            "UFW outgoing ........ $UFW_OUTGOING" "Admin account ....... ${ADMIN_USER:-(none — Enter to choose)}"
            "Log rotation ........ $LOGS" "Remote logging ...... $(remote_label)" "Done")
        draw_main
        list_dialog "Settings" "${items[@]}" || return
        case $LIST in
            0) input_dialog "Admin e-mail" "Where Fail2Ban, auditd and chkrootkit send alerts:" "$ADMIN_EMAIL" &&
                { [[ $INPUT == root || $INPUT =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] && ADMIN_EMAIL=$INPUT || flash "Invalid e-mail"; } ;;
            1) input_dialog "Extra UFW ports" "Comma list, e.g. 80/tcp,443/tcp,51820/udp:" "$EXTRA_PORTS" &&
                { valid_ports "$INPUT" && EXTRA_PORTS=$INPUT || flash "Invalid port list"; } ;;
            2) input_dialog "SSH allow group" "Only members may log in over SSH (5.1.4):" "$SSH_GROUP" &&
                { [[ $INPUT =~ ^[a-z_][a-z0-9_-]*$ ]] && SSH_GROUP=$INPUT || flash "Invalid group name"; } ;;
            3) [[ $UFW_OUTGOING == allow ]] && UFW_OUTGOING=deny || UFW_OUTGOING=allow ;;
            4) action_admin ;;
            5) action_logrotation ;;
            6) action_remote_log ;;
            *) return ;;
        esac
    done
}
help_file() {
    local f
    f=$(mktemp)
    cat >"$f" <<EOF
#Mission Control — keys
  ↑ ↓ PgUp PgDn Home End   move through sections and controls
  ← →                      fold / unfold a section (← on a control jumps to its section)
  Space                    select / deselect a control (on a section: all failing controls in it)
  Enter                    section: fold/unfold · control: actions menu · button: activate
  Tab / Shift-Tab          move between the control tree and the button bar
  p  change CIS profile    s  settings                 a  audit again
  d  dry run selection     h  help                     q / Esc  quit
  r  restore               c  change values / undo     (buttons appear after the first Apply)
  /  find a control        l  show / hide controls outside your profile
  A  select all failing    N  select none
  Apply (orange, next to Dry run) has no shortcut key on purpose: Tab, move right to it, Enter.
  The first time you apply with untouched settings, they are shown for a last check.

#Status icons
  ✔ pass   ✘ fail   ◆ review (manual check)   ○ not applicable   ↻ configured, active after reboot
  [■] selected  [ ] not selected  ·  review only      ⚠ has side effects — read the RISK line

#Restore and Change (next to Apply once this script has changed the machine)
  • Every Apply first saves all of /etc as a compressed snapshot in $SNAP_DIR
    (named with the script version and the date; the newest $((SNAP_KEEP - 1)) are kept, plus the very first).
  • Restore → Undo a whole run puts back every file that run changed.
    Restore → Snapshot puts back the files this script changed, or the whole of /etc.
    Restore → Packages reinstalls packages this script removed and removes packages it added
    (auditd, AIDE, UFW …). Greyed-out entries cannot be changed; the note says why.
  • Change lets you set your own value for SSH, password and timeout settings, and undo any
    single setting (SSH, passwords, 2FA, firewall …) back to what it was before this script.
    A value outside the CIS range is allowed: the check then shows as failing, marked
    "your own value", and is not selected again by default.
  • When an Apply removes packages you choose: keep their configuration and data (a reinstall
    brings the service back as it was) or remove them permanently.
  • The profile you used and your own values are saved in /etc/cis-hardening.conf.

#Safety
  • Every file is backed up to $BACKUP_ROOT/run-<id> before it changes.
    Undo a run:  sudo ./$SCRIPT_NAME --restore <id>      History: --list-runs   Changes: --list-changes
  • SSH changes are validated with 'sshd -t' and rolled back automatically if invalid.
  • The firewall always allows the SSH port sshd actually listens on before it is enabled.
  • Controls marked ⚠ are never pre-selected when the feature looks in use
    (e.g. IP forwarding on a Docker host, overlayfs with containers).
  • Dry run shows the exact diff of every file and every command without touching the system.

#Disk space, log rotation and remote logging (6.4.x under Logging & Auditing)
  • 6.4.1-6.4.7 warn when a partition is too small or nearly full for logs, audit records and
    caches. "⚠ low disk" in the top bar means at least one is. They are review-only.
  • 6.4.8 keeps logs from filling the disk. Settings → Log rotation: Automatic sizes the limits
    to your log partition; Manual lets you set journal size, days kept, how often log files
    rotate and how many copies are kept, and whether audit logs are all kept or capped.
  • 6.4.9 sends a copy of all logs to a log server. Settings → Remote logging switches it on
    or off and sets the server, port and protocol (tcp, udp or tls). Apply 6.4.9 afterwards.
  • Settings are saved to /etc/cis-hardening.conf when you apply and reused on later runs.

#Command line
  --audit   read-only report       --dry-run   plan only        --apply --yes   unattended
  --profile l1-server|l2-server|l1-workstation|l2-workstation    --controls 5.1,3.3,X.2
  --list-runs   --list-changes   --undo IDS|all   --set ID:KEY=VALUE   --restore RUN_ID
  --restore-snapshot FILE [--all-etc]   --package-removal keep|purge
  --reinstall-package NAMES   --remove-package NAMES          (--help lists everything)
EOF
    viewer "Help" "$f"
    rm -f "$f"
}
action_search() {
    input_dialog "Find control" "Type an ID or words from the title (e.g. 5.1.13 or grace):" "" || return
    local q=${INPUT,,} i k
    [[ -z $q ]] && return
    for ((i = 0; i < NCTL; i++)); do
        if [[ ${C_ID[i],,} == "$q"* || ${C_TITLE[i],,} == *"$q"* ]]; then
            S_OPEN[${C_SEC[i]}]=1
            in_profile "$i" || is_extra "$i" || SHOW_ALL=1
            rebuild_rows
            for k in "${!ROWS[@]}"; do [[ ${ROWS[k]} == "C:$i" ]] && CUR=$k; done
            clamp_cursor
            FOCUS=tree
            return
        fi
    done
    flash "No control matches '$INPUT'"
}
control_menu() {
    local i=$1 items=()
    items=("Toggle selection" "Re-check this control" "Dry run this control" "Apply this control now" "Close")
    list_dialog "${C_ID[i]}  ${C_TITLE[i]:0:40}" "${items[@]}" || return
    case $LIST in
        0) toggle_row ;;
        1) load_caches </dev/null; load_audit_facts </dev/null; audit_one "$i" </dev/null; compute_score; SCORE_SHOWN=$SCORE; flash "${C_ID[i]} → ${C_STATUS[i]}" ;;
        2) selectable "$i" || { flash "Review only — nothing to apply"; return; }; SEL_ORDER=("$i"); run_ui dry ;;
        3) selectable "$i" || { flash "Review only — nothing to apply"; return; }
            local keep=("${C_SEL[@]}") k
            for k in "${!C_SEL[@]}"; do C_SEL[k]=0; done
            C_SEL[i]=1
            action_apply
            [[ $DLG == -1 || $DLG == 0 ]] && C_SEL=("${keep[@]}") ;;
    esac
}
toggle_row() {
    local e=${ROWS[CUR]} i k any=0
    if [[ $e == S:* ]]; then
        k=${e#S:}
        for ((i = 0; i < NCTL; i++)); do
            [[ ${C_SEC[i]} == "$k" && ${C_STATUS[i]} == fail && ${C_SEL[i]} == 0 ]] && selectable "$i" && { [[ $k == X ]] || { ! is_extra "$i" && in_profile "$i"; }; } && any=1
        done
        for ((i = 0; i < NCTL; i++)); do
            [[ ${C_SEC[i]} == "$k" ]] || continue
            if ((any)); then
                [[ ${C_STATUS[i]} == fail ]] && selectable "$i" && { [[ $k == X ]] || { ! is_extra "$i" && in_profile "$i"; }; } && C_SEL[i]=1
            else C_SEL[i]=0; fi
        done
        ((any)) && flash "Selected all failing controls in section $k" || flash "Cleared section $k"
        return
    fi
    i=${e#C:}
    if selectable "$i"; then
        C_SEL[i]=$((1 - C_SEL[i]))
        ((C_SEL[i])) && [[ -n ${C_RISK[i]} ]] && flash "⚠ ${C_RISK[i]}"
    else
        flash "${C_ID[i]} is review-only — fix it manually"
    fi
}

tui_main() {
    local i
    tui_init
    tui_scan
    default_select
    rebuild_rows
    animate_score 0 "$SCORE"
    SETTINGS_SIG0=$(settings_sig)
    set_buttons
    flash "Scan complete · $CNT_FAIL failing controls pre-selected · h for help"
    disk_flash
    if ((${#DISK_LOW[@]} == 0)) && last_apply; then # this script has been here before
        stamp_h "$LA_ID"
        flash "Last run $SH · $(profile_name "$LA_PROFILE") · $LA_OK control(s) applied · score $LA_BEFORE% → $LA_AFTER% · Restore and Change are next to Apply"
    fi
    while true; do
        if ((RESIZED)); then RESIZED=0; tui_size; clamp_cursor; printf '%s\e[2J' "$N0"; fi
        draw_main
        read_key 1
        local e=${ROWS[CUR]:-}
        if ((COLS < 100 || LINES < 28)); then [[ $KEY == q ]] && break; continue; fi
        if [[ $FOCUS == buttons ]]; then
            case $KEY in
                LEFT | BTAB) ((BTN > 0)) && ((BTN--)); continue ;;
                RIGHT) ((BTN < ${#BUTTONS[@]} - 1)) && ((BTN++)); continue ;;
                TAB | UP | ESC) FOCUS=tree; continue ;;
                ENTER | SPACE)
                    case ${BUTTONS[BTN]} in
                        Profile) KEY=p ;; Settings) KEY=s ;; Audit) KEY=a ;; "Dry run") KEY=d ;; Apply) KEY=APPLY ;;
                        Restore) KEY=r ;; Change) KEY=c ;; Help) KEY=h ;; Quit) KEY=q ;;
                    esac ;;
            esac
        fi
        case $KEY in
            UP) ((CUR--)); clamp_cursor ;;
            DOWN) ((CUR++)); clamp_cursor ;;
            PGUP) CUR=$((CUR - PH + 1)); clamp_cursor ;;
            PGDN) CUR=$((CUR + PH - 1)); clamp_cursor ;;
            HOME) CUR=0; clamp_cursor ;;
            END) CUR=$((${#ROWS[@]} - 1)); clamp_cursor ;;
            LEFT)
                if [[ $e == S:* ]]; then S_OPEN[${e#S:}]=0; rebuild_rows
                else
                    local k=$CUR
                    while ((k > 0)) && [[ ${ROWS[k]} != S:* ]]; do ((k--)); done
                    CUR=$k; clamp_cursor
                fi ;;
            RIGHT) [[ $e == S:* ]] && { S_OPEN[${e#S:}]=1; rebuild_rows; } ;;
            SPACE) toggle_row ;;
            ENTER)
                if [[ $e == S:* ]]; then S_OPEN[${e#S:}]=$((1 - S_OPEN[${e#S:}])); rebuild_rows
                else control_menu "${e#C:}"; fi ;;
            TAB | BTAB) FOCUS=buttons ;;
            a) action_audit ;;
            d) action_dry ;;
            APPLY) action_apply ;; # only from the Apply button: there is no shortcut key on purpose
            p) action_profile ;;
            s) action_settings ;;
            r) if ((HAS_PREV)); then action_restore; else flash "Nothing to restore yet — this script has not changed this machine"; fi ;;
            c) action_change ;;
            /) action_search ;;
            l) SHOW_ALL=$((1 - SHOW_ALL)); rebuild_rows; ((SHOW_ALL)) && flash "Showing all levels (dimmed = outside profile)" || flash "Showing your profile only" ;;
            A) for ((i = 0; i < NCTL; i++)); do ! is_extra "$i" && [[ ${C_STATUS[i]} == fail ]] && in_profile "$i" && selectable "$i" && C_SEL[i]=1; done; flash "Selected every failing control in the profile" ;;
            N) for ((i = 0; i < NCTL; i++)); do C_SEL[i]=0; done; flash "Selection cleared" ;;
            h | '?' | F1) help_file ;;
            q | ESC)
                dialog "Quit" "$P_ACC" "Leave Mission Control?"$'\n'"~Nothing is changed unless you ran Apply." "Stay|Quit" 1
                ((DLG == 1)) && break ;;
        esac
    done
    tui_end
    printf '%s\n' "${BLD}Aureum CIS Hardening${R} · score $SCORE% (L$PROFILE_LVL $([[ $PROFILE_TYPE == S ]] && echo Server || echo Workstation)) · runs in $BACKUP_ROOT"
}

# ==========================================================================================
#  Restore and Change screens (shown once this script has changed the machine before)
# ==========================================================================================
HAS_PREV=0
set_buttons() { # Restore and Change appear next to Apply once there is something to restore or change
    HAS_PREV=0
    prev_run && HAS_PREV=1
    if ((HAS_PREV)); then
        BUTTONS=("Profile" "Settings" "Audit" "Dry run" "Apply" "Restore" "Change" "Help" "Quit")
        BTN_ICON=("◈" "≡" "▶" "◇" "✦" "↺" "✎" "?" "✕")
    else
        BUTTONS=("Profile" "Settings" "Audit" "Dry run" "Apply" "Help" "Quit")
        BTN_ICON=("◈" "≡" "▶" "◇" "✦" "?" "✕")
    fi
    ((BTN >= ${#BUTTONS[@]})) && BTN=$((${#BUTTONS[@]} - 1))
    return 0
}

# tui_task TITLE function args… — runs it in the background behind a spinner, then shows what it printed
tui_task() {
    local title=$1 out pid rc k=0
    shift
    out=$(mktemp)
    (
        R="" BLD="" DIM="" ITL="" UND="" RED="" GRN="" YEL="" BLU="" MAG="" CYN="" GRY="" ORG="" PNK="" WHT=""
        ASSUME_YES=1
        "$@"
    ) </dev/null >"$out" 2>&1 &
    pid=$!
    modal_frame 64 5 "$title" "$P_ACC"
    while kill -0 "$pid" 2>/dev/null; do
        mline $((MY + 1)) "${SPIN[k++ % 10]} Working — please wait…" a
        read_key 0.1
    done
    wait "$pid"
    rc=$?
    viewer "$title" "$out"
    rm -f "$out"
    return $rc
}
task_restore_run() { # run-id
    restore_run "$1"
    RUN_ID=$(date +%Y%m%d-%H%M%S) SNAPSHOT=""
    drop_records_of "$1"
    history_add restore 0 0 0 0 "restored run $1"
}
task_restore_snap() { # file all(0|1)
    local what="snapshot ${1##*/}"
    (($2)) && what+=" (all of /etc)"
    new_run
    take_snapshot && say "The current /etc was saved first: ${SNAPSHOT##*/}" && say ""
    restore_snapshot "$1" "$2" || return 1
    history_add restore 0 0 0 0 "$what"
}
after_restore() { # the machine changed under us: reload the saved settings and check everything again
    local a before=$SCORE
    OVR=()
    load_saved_settings
    for a in "${!OVR[@]}"; do ovr_set "$a=${OVR[$a]}" || unset "OVR[$a]"; done
    printf '%s\e[2J' "$N0"
    tui_scan
    default_select
    rebuild_rows
    set_buttons
    animate_score "$before" "$SCORE"
}
ssh_note() { [[ -n ${SSH_CONNECTION:-} ]] && printf '\n\n!You are on SSH: keep this session open until a new login works.'; }

# ---- Restore -------------------------------------------------------------------------------
restorable_runs() { # → RR_ID[] RR_LABEL[] newest first: Apply runs whose backups are still on disk
    local id kind prof ok err b a ver snap sum gone=" "
    RR_ID=() RR_LABEL=()
    [[ -r $F_HISTORY ]] || return 0
    while IFS=$US read -r id kind prof ok err b a ver snap sum; do
        if [[ $kind == restore && $sum == "restored run "* ]]; then gone+="${sum#restored run } "; fi
        [[ $kind == apply && -s $BACKUP_ROOT/run-$id/manifest && $gone != *" $id "* ]] || continue
        stamp_h "$id"
        RR_ID+=("$id")
        RR_LABEL+=("$SH · $ok control(s) applied · $(profile_name "$prof") · score $b% → $a%")
    done < <(tac "$F_HISTORY")
}
restore_runs() {
    local items=() k
    restorable_runs
    if ((${#RR_ID[@]} == 0)); then
        dialog "Undo a whole run" "$P_ACC" "There is no Apply run left to undo."$'\n'"~Runs that were already restored are not listed." "OK"
        return
    fi
    LIST_DESC=() LIST_NOTE=()
    for k in "${!RR_ID[@]}"; do
        items+=("${RR_LABEL[k]}")
        LIST_DESC+=("Every file this run changed goes back to what it was just before the run. If a later run changed the same file, that later change is lost as well. Packages stay as they are.")
        LIST_NOTE+=("Run ${RR_ID[k]} · backups in $BACKUP_ROOT/run-${RR_ID[k]}")
    done
    draw_main
    list_dialog "Undo a whole run" "${items[@]}" || return
    k=$LIST
    dialog "Undo a whole run" 215 "#Put back everything this run changed?"$'\n'"${RR_LABEL[k]}"$'\n'$'\n'"~Packages are not changed here — see Restore → Packages.$(ssh_note)" "Cancel|Restore" 0
    ((DLG == 1)) || return
    tui_task "Restoring run ${RR_ID[k]}" task_restore_run "${RR_ID[k]}"
    after_restore
    flash "Run ${RR_ID[k]} was restored · everything was checked again"
}
restore_snaps() {
    local items=() files=() k f ver id sz label all
    list_snapshots
    if ((${#SNAPS[@]} == 0)); then
        dialog "Snapshots" "$P_ACC" "There is no snapshot of /etc yet."$'\n'"~One is saved in $SNAP_DIR every time you apply." "OK"
        return
    fi
    LIST_DESC=() LIST_NOTE=()
    for ((k = ${#SNAPS[@]} - 1; k >= 0; k--)); do
        f=${SNAPS[k]}
        [[ $f =~ v([0-9.]+)-([0-9]{8}-[0-9]{6})\.tar\.gz$ ]] || continue
        ver=${BASH_REMATCH[1]} id=${BASH_REMATCH[2]}
        stamp_h "$id"
        sz=$(du -h "$f" 2>/dev/null | cut -f1)
        label="$SH · script v$ver · $sz"
        ((k == 0)) && label+="  ◂ oldest kept"
        items+=("$label")
        files+=("$f")
        LIST_DESC+=("All of /etc as it was just before the run of $SH, with the list of installed packages. The newest $((SNAP_KEEP - 1)) snapshots are kept, plus the very first one.")
        LIST_NOTE+=("${f##*/}")
    done
    draw_main
    list_dialog "Put /etc back from a snapshot" "${items[@]}" || return
    k=$LIST
    f=${files[k]}
    dialog "Restore from snapshot" 215 "#${items[k]%%  ◂*}"$'\n'$'\n'"Changed files: only the files this script has changed go back."$'\n'"All of /etc:   every file goes back — users, passwords, network"$'\n'"               and anything else changed since then."$'\n'$'\n'"~The /etc of right now is saved as a new snapshot first.$(ssh_note)" "Cancel|All of /etc|Changed files" 2
    case $DLG in
        2) all=0 ;;
        1)
            dialog "All of /etc" 203 "!This replaces every file in /etc with the snapshot copy."$'\n'"!Accounts, passwords and services added since then are lost."$'\n'$'\n'"Go ahead?" "Cancel|Replace all of /etc" 0
            ((DLG == 1)) || return
            all=1 ;;
        *) return ;;
    esac
    tui_task "Restoring snapshot" task_restore_snap "$f" "$all"
    after_restore
    flash "Snapshot restored · everything was checked again"
}
restore_pkgs() {
    local items k verb mode body deps p
    while true; do
        pkg_list
        if ((${#PK_NAME[@]} == 0)); then
            dialog "Packages" "$P_ACC" "This script has not added or removed any package"$'\n'"that is still in that state." "OK"
            return
        fi
        items=() LIST_DESC=() LIST_NOTE=() LIST_OFF=()
        for k in "${!PK_NAME[@]}"; do
            p=${PK_NAME[k]}
            fit "$p" 30
            if [[ ${PK_ACT[k]} == removed ]]; then
                items+=("↻ Reinstall  $FIT ${PK_VER[k]}")
                if ((PK_OK[k])); then
                    if [[ ${PK_MODE[k]} == purge ]]; then LIST_DESC[k]="$p was removed by ${PK_CTL[k]}, permanently: it comes back with default settings. The check ${PK_CTL[k]} will fail again while it is installed."
                    else LIST_DESC[k]="$p was removed by ${PK_CTL[k]}. Its configuration and data were kept, so it comes back as it was. The check ${PK_CTL[k]} will fail again while it is installed."; fi
                    LIST_NOTE[k]="Enter to reinstall"
                else
                    LIST_OFF[k]=1
                    LIST_DESC[k]="$p was removed by ${PK_CTL[k]}."
                    LIST_NOTE[k]="Cannot be reinstalled: ${PK_WHY[k]}"
                fi
            else
                items+=("✕ Remove     $FIT ${PK_VER[k]}")
                if ((PK_OK[k])); then
                    pkg_users "$p"
                    deps=${PU[*]}
                    LIST_DESC[k]="$p was installed by ${PK_CTL[k]}. Removing it deletes its configuration too. Settings that depend on it are undone first: ${deps:-none on record}."
                    LIST_NOTE[k]="Enter to remove"
                else
                    LIST_OFF[k]=1
                    LIST_DESC[k]="$p was installed by ${PK_CTL[k]}."
                    LIST_NOTE[k]="Kept: ${PK_WHY[k]}"
                fi
            fi
        done
        draw_main
        list_dialog "Packages added or removed by this script" "${items[@]}" || return
        k=$LIST
        p=${PK_NAME[k]}
        if [[ ${PK_ACT[k]} == removed ]]; then
            verb="Reinstall" mode=pkgadd
            body="#Reinstall $p?"$'\n'"~Installed again with apt. Nothing else is changed."
        else
            verb="Remove" mode=pkgrm
            pkg_users "$p"
            body="#Remove $p and its configuration?"
            if ((${#PU[@]})); then body+=$'\n'"These settings are undone first:"$'\n'"  ${PU[*]:0:9}"; fi
            body+=$'\n'"~Libraries that came with it stay until you run apt autoremove."
        fi
        while true; do
            dialog "$verb package" 215 "$body" "Cancel|Preview|$verb" 1
            case $DLG in
                1) RUN_PKGS=("$p"); run_ui "$mode" 1; draw_main ;;
                2) RUN_PKGS=("$p"); run_ui "$mode"; break ;;
                *) break ;;
            esac
        done
    done
}
action_restore() {
    local items
    while true; do
        restorable_runs
        list_snapshots
        pkg_list
        items=("Undo a whole run ............... ${#RR_ID[@]} run(s)"
            "Put /etc back from a snapshot .. ${#SNAPS[@]} snapshot(s)"
            "Packages ....................... ${#PK_NAME[@]} added or removed"
            "Done")
        LIST_DESC=("Puts back every file one Apply run changed, exactly as it was before that run. To undo a single setting instead, use Change."
            "Every Apply first saves all of /etc, compressed, in $SNAP_DIR. Put back only the files this script changed, or the whole of /etc."
            "Reinstall packages this script removed, or remove packages it installed (auditd, AIDE, UFW …). Greyed-out entries cannot be changed."
            "Back to the main screen.")
        LIST_NOTE=()
        draw_main
        list_dialog "Restore" "${items[@]}" || return
        case $LIST in
            0) restore_runs ;;
            1) restore_snaps ;;
            2) restore_pkgs ;;
            *) return ;;
        esac
    done
}

# ---- Change ----------------------------------------------------------------------------------
ep_count() { local n c=0; for n in "${!EP_ID[@]}"; do [[ ${EP_GROUP[n]} == "$1" ]] && ((c++)); done; echo "$c"; }
change_value() { # param-index → 0 if the value you want changed
    local n=$1 key="${EP_ID[$1]}:${EP_KEY[$1]}" t=${EP_TYPE[$1]} v cur own min max ch items=() vals=()
    ep_current "$n"
    cur=$EPV own=${OVR[$key]:-}
    case $t in
        choice:*)
            IFS=, read -ra vals <<<"${t#choice:}"
            LIST_DESC=() LIST_NOTE=()
            LIST_DEFAULT=0
            for ch in "${!vals[@]}"; do
                v=${vals[ch]}
                items+=("$v$([[ ${v,,} == "${cur,,}" ]] && echo '   (in force now)')$(ep_cis_ok "$n" "$v" && echo '   ✔ CIS')")
                [[ ${v,,} == "${own:-$cur}" ]] && LIST_DEFAULT=$ch
            done
            draw_main
            list_dialog "${EP_LABEL[n]}" "${items[@]}" || return 1
            v=${vals[LIST]} ;;
        *)
            if [[ $t == int:* ]]; then
                IFS=: read -r _ min max <<<"$t"
                ch="A whole number from $min to $max${EP_UNIT[n]:+ (${EP_UNIT[n]})}:"
            else ch="Three numbers such as 10:30:60:"; fi
            draw_main
            input_dialog "${EP_LABEL[n]}" "$ch" "${own:-$cur}" "CIS asks for ${EP_CIS[n]} · leave blank to go back to the CIS value" || return 1
            v=${INPUT// /} ;;
    esac
    if [[ -z $v ]]; then
        [[ -n $own ]] || return 1
        unset "OVR[$key]"
        SETTINGS_TOUCHED=1
        return 0
    fi
    if ! ep_valid "$n" "$v"; then dialog "Not allowed" 203 "!$EPM" "OK"; return 1; fi
    [[ ${v,,} == "${own,,}" ]] && return 1
    if [[ -z $own && ${v,,} == "${cur,,}" ]]; then flash "$v is already the value in force"; return 1; fi
    if ! ep_cis_ok "$n" "$v"; then
        dialog "Outside the CIS range" 215 "!CIS asks for ${EP_CIS[n]}. You chose $v."$'\n'$'\n'"The check ${EP_ID[n]} will then show as failing, marked as"$'\n'"your own value, and is no longer selected by default." "Cancel|Use $v" 0
        ((DLG == 1)) || return 1
    fi
    OVR[$key]=$v
    SETTINGS_TOUCHED=1
    return 0
}
change_commit() { # control ids whose wanted values changed
    local id list=() i body
    for id in "$@"; do ctl_index "$id" && list+=("$CI"); done
    ((${#list[@]})) || return 0
    body="#${#list[@]} setting(s) to write"
    for i in "${list[@]:0:8}"; do body+=$'\n'"  ${C_ID[i]}  ${C_TITLE[i]}"; done
    body+=$'\n'$'\n'"~Apply now writes just these (each file is backed up first)."$'\n'"~Later keeps them selected for your next Apply.$(ssh_note)"
    while true; do
        dialog "Your changes" "$P_ACC" "$body" "Later|Preview|Apply now" 2
        case $DLG in
            2)
                if ((!OS_SUPPORTED && !FORCE)) || { in_container && ((!FORCE)); }; then
                    dialog "Cannot apply here" 203 "!This system is not a supported target (or is a container)."$'\n'"Restart with --force to apply anyway." "OK"
                    continue
                fi
                SEL_ORDER=("${list[@]}")
                RUN_NOSNAP=1
                run_ui apply
                RUN_NOSNAP=0
                return ;;
            1) SEL_ORDER=("${list[@]}"); run_ui dry; draw_main ;;
            *)
                for i in "${list[@]}"; do audit_one "$i" </dev/null; [[ ${C_STATUS[i]} == fail ]] && C_SEL[i]=1; done
                compute_score
                flash "Your values are kept and selected for the next Apply"
                return ;;
        esac
    done
}
change_group() { # group title
    local g=$1 title=$2 idx=() n k items v note own lbl dots="............................................................"
    local -A touched=()
    for n in "${!EP_ID[@]}"; do [[ ${EP_GROUP[n]} == "$g" ]] && idx+=("$n"); done
    k=0
    while true; do
        items=() LIST_DESC=() LIST_NOTE=()
        for n in "${idx[@]}"; do
            ep_current "$n"
            own=${OVR[${EP_ID[n]}:${EP_KEY[n]}]:-}
            v=${EPV:-not set}
            lbl="${EP_LABEL[n]} $dots"
            lbl="${lbl:0:50} $v"
            [[ $v =~ ^[0-9]+$ && -n ${EP_UNIT[n]} ]] && lbl+=" ${EP_UNIT[n]}"
            [[ -n $own && ${own,,} != "${v,,}" ]] && lbl+="  → $own (not applied yet)"
            items+=("$lbl")
            ctl_index "${EP_ID[n]}"
            LIST_DESC+=("${EP_ID[n]} · ${C_TITLE[CI]}. ${C_DESC[CI]}")
            note="CIS asks for ${EP_CIS[n]}"
            [[ -n $EPN ]] && note+=" · now the $EPN"
            [[ -n $own ]] && note+=" · your value: $own"
            LIST_NOTE+=("$note")
        done
        items+=("Done")
        LIST_DESC+=("Back. If you changed a value, you are asked whether to apply it now.")
        LIST_NOTE+=("")
        LIST_DEFAULT=$k
        draw_main
        list_dialog "Change · $title" "${items[@]}" || break
        ((LIST >= ${#idx[@]})) && break
        k=$LIST
        change_value "${idx[k]}" && touched[${EP_ID[idx[k]]}]=1
    done
    ((${#touched[@]})) || return 0
    draw_main
    change_commit "${!touched[@]}"
}
change_undo() {
    local items id sel i a body
    while true; do
        changed_ids
        if ((${#CHANGED[@]} == 0)); then
            dialog "Undo a setting" "$P_ACC" "Nothing to undo: no setting changed by this script is on record." "OK"
            return
        fi
        items=("Undo all ${#CHANGED[@]} settings listed here")
        LIST_DESC=("Every setting listed here goes back to what it was before this script first changed it. Packages stay as they are (see Restore → Packages).")
        LIST_NOTE=("") LIST_OFF=()
        ((${#CHANGED[@]} < 2)) && LIST_OFF[0]=1 && LIST_NOTE[0]="Only one setting is on record — choose it below"
        for id in "${CHANGED[@]}"; do
            ctl_index "$id"
            change_info "$id"
            stamp_h "$CH_WHEN"
            fit "$id" 10
            a=$FIT
            fit "${C_TITLE[CI]}" 50
            items+=("$a $FIT ${SH% *}")
            LIST_DESC+=("${C_DESC[CI]}")
            case $CH_UNDOABLE in
                1) LIST_NOTE+=("Goes back to what it was before this script changed it ($CH_FILES file change(s), $CH_CMDS command(s))") ;;
                2) LIST_NOTE+=("Partly: $CH_STUCK step(s) cannot be reversed automatically, the rest can") ;;
                *) LIST_NOTE+=("Cannot be undone automatically"); LIST_OFF[${#items[@]} - 1]=1 ;;
            esac
        done
        draw_main
        list_dialog "Undo a setting" "${items[@]}" || return
        sel=()
        if ((LIST == 0)); then
            for ((i = ${#CHANGED[@]} - 1; i >= 0; i--)); do ctl_index "${CHANGED[i]}" && sel+=("$CI"); done
        else
            ctl_index "${CHANGED[LIST - 1]}" && sel+=("$CI")
        fi
        body="#Undo ${#sel[@]} setting(s)?"
        for i in "${sel[@]:0:8}"; do body+=$'\n'"  ${C_ID[i]}  ${C_TITLE[i]}"; done
        ((${#sel[@]} > 8)) && body+=$'\n'"  … and $((${#sel[@]} - 8)) more"
        body+=$'\n'$'\n'"~Each goes back to what it was before this script changed it.$(ssh_note)"
        while true; do
            dialog "Undo" 215 "$body" "Cancel|Preview|Undo" 1
            case $DLG in
                1) SEL_ORDER=("${sel[@]}"); run_ui undo 1; draw_main ;;
                2) SEL_ORDER=("${sel[@]}"); run_ui undo; break ;;
                *) break ;;
            esac
        done
    done
}
action_change() {
    local items
    while true; do
        changed_ids
        items=("SSH login ............ $(ep_count ssh) values"
            "Password rules ....... $(ep_count pw) values"
            "Timeouts ............. $(ep_count time) values"
            "Undo a setting ....... ${#CHANGED[@]} changed by this script"
            "Done")
        LIST_DESC=("Login grace time, password attempts, sessions, idle disconnect, root login, forwarding. Set your own value where the CIS one does not suit you."
            "Password length and complexity, lockout after failed logins, password history, expiry and warning days."
            "How long an idle shell stays open and how long sudo remembers your password."
            "Put one setting (or all of them) back to what it was before this script changed it — SSH, passwords, 2FA, firewall, kernel settings and the rest. Packages are handled under Restore."
            "Back to the main screen.")
        LIST_NOTE=()
        draw_main
        list_dialog "Change" "${items[@]}" || return
        case $LIST in
            0) change_group ssh "SSH login" ;;
            1) change_group pw "Password rules" ;;
            2) change_group time "Timeouts" ;;
            3) change_undo ;;
            *) return ;;
        esac
    done
}

# =================================================================================
#  main
# =================================================================================
ensure_utf8() {
    case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
        *UTF-8* | *utf8* | *UTF8* | *utf-8*) ;;
        *) export LC_ALL=C.UTF-8 ;;
    esac
}

cleanup_exit() {
    splash_bg_stop
    if [[ -n $FS_SCAN_PID ]] && kill -0 "$FS_SCAN_PID" 2>/dev/null; then
        pkill -P "$FS_SCAN_PID" 2>/dev/null
        kill "$FS_SCAN_PID" 2>/dev/null
    fi
    [[ -n $FS_SCAN_FILE ]] && rm -f "$FS_SCAN_FILE"
    [[ -n $SPL_FILE ]] && rm -f "$SPL_FILE"
    return 0
}

main() {
    ensure_utf8
    tui_strings
    trap cleanup_exit EXIT
    load_saved_settings
    parse_args "$@"
    setup_colors
    [[ $MODE == help ]] && { usage; exit 0; }
    detect_os
    register_controls
    NCTL=${#C_ID[@]}
    register_params
    local a
    for a in "${!OVR[@]}"; do ovr_set "$a=${OVR[$a]}" || unset "OVR[$a]"; done # saved values: keep only valid ones
    for a in "${SET_ARGS[@]}"; do
        ovr_set "$a" || die "--set: '$a' is not a setting you can change, or the value is not allowed (see the README)" 2
        SETTINGS_TOUCHED=1
    done
    [[ $MODE == list ]] && { cli_list; exit 0; }
    ((EUID == 0)) || die "please run with sudo — root is needed to read sshd, shadow, PAM and audit settings"
    have dpkg-query || die "this tool supports Debian and Ubuntu only"
    ((OS_SUPPORTED)) || warn "$OS_NAME is not a supported target — audit and dry run only (use --force to apply)"
    umask 022
    case $MODE in
        list-runs) cli_history ;;
        list-changes) cli_list_changes ;;
        restore) cli_restore_run ;;
        restore-snapshot) cli_restore_snapshot; exit $? ;;
        undo) cli_undo; exit $? ;;
        pkg-reinstall) cli_pkg reinstall; exit $? ;;
        pkg-remove) cli_pkg remove; exit $? ;;
        audit) cli_audit; exit $? ;;
        dry-run) cli_dry_run; exit $? ;;
        apply) cli_apply; exit $? ;;
        tui) tui_main ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi

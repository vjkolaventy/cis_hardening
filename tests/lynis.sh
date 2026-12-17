#!/usr/bin/env bash
# Exercise the same phase prompts and parser used by both Apply entry points.
source ./cis_hardening.sh
fail() { echo "FAIL: $*" >&2; exit 1; }
RUN_DIR=$(mktemp -d) || exit 1
trap 'rm -rf -- "$RUN_DIR"' EXIT
lynis_dir=""
lynis_binary() { echo "$RUN_DIR/fixture"; }
load_pkgs() { :; }
run_wait() { wait "$1"; }
dialog() { DLG=$choice; }
viewer() { test -s "$2" || fail "empty viewer"; }
cat >"$RUN_DIR/fixture" <<'FIXTURE'
#!/usr/bin/env bash
while (($#)); do
    if [[ $1 == --report-file ]]; then report=$2; break; fi
    shift
done
{
    echo lynis_version=3.1.1
    echo lynis_tests_done=250
    echo 'tests_executed=TEST-1234|TEST-5678|'
    echo report_datetime_end=completed
    if [[ $report == */before/* ]]; then
        echo hardening_index=0
        echo 'warning[]=TEST-1234|Old finding|-|-|'
    else
        echo hardening_index=70
        echo 'suggestion[]=TEST-5678|New finding|-|-|'
    fi
} >"$report"
exit 78
FIXTURE
chmod +x "$RUN_DIR/fixture"
choice=0
lynis_offer before tui
[[ -z $lynis_dir ]] || fail "declined audit created results"
ASSUME_YES=1
lynis_offer before cli
[[ -z $lynis_dir ]] || fail "unattended default ran audit"
choice=1
lynis_offer before tui
[[ $(cat "$lynis_dir/before/metrics") == "3.1.1 0 250 1 0" ]] || fail "baseline"
choice=0
lynis_offer after tui
[[ ! -e $lynis_dir/after ]] || fail "after consent inherited"
LYNIS_MODE=run
lynis_offer after cli >/dev/null
[[ $(cat "$lynis_dir/after/metrics") == "3.1.1 70 250 0 1" ]] || fail "post scan"
grep -A1 '^Only reported before' "$lynis_dir/summary.txt" | grep -q TEST-1234 || fail "old finding"
grep -A1 '^Only reported after' "$lynis_dir/summary.txt" | grep -q TEST-5678 || fail "new finding"
lynis_dir=""
sed -i '/echo report_datetime_end/d' "$RUN_DIR/fixture"
lynis_offer after cli >/dev/null
grep -q 'after *Incomplete' "$lynis_dir/summary.txt" || fail "partial report"
[[ ! -e $lynis_dir/after/metrics ]] || fail "partial scan accepted"

pkg_installed() { return 0; }
apt-config() {
    printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' "APT::Periodic::Enable \"$periodic\";"
}
periodic=0
if audit_x_autoupd; then fail "disabled periodic updates passed"; fi
periodic=1
audit_x_autoupd || fail "effective daily settings"

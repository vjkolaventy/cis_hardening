#!/usr/bin/env bash
# Invoke only via test-cli.sh in its private, network-isolated account fixture.
set -euo pipefail
[[ -f /.dockerenv && $EUID == 0 && $(stat -f -c %T /fixtures) == tmpfs ]] ||
    { echo 'Refusing to create accounts outside the disposable fixture' >&2; exit 2; }
# shellcheck source=cis_hardening.sh
source /src/cis_hardening.sh

STATE=/fixtures/state
preflight() { [[ -f /.dockerenv && $(stat -f -c %T /fixtures) == tmpfs ]]; }
# Containers have a real packaged sshd and PAM stack. Supply the service-manager
# metadata that a fresh systemd start would expose on a booted VM.
started='2099-01-01 00:00:00 UTC'
systemctl() {
    case "$*" in
        daemon-reload|'is-active --quiet ssh.service') return 0 ;;
        'show -p ExecStart --value ssh.service') echo 'argv[]=/usr/sbin/sshd -D ;' ;;
        'show -p Environment --value ssh.service'|'show -p EnvironmentFiles --value ssh.service') return 0 ;;
        'show -p ActiveEnterTimestamp --value ssh.service') echo "$started" ;;
        *) return 1 ;;
    esac
}
die() { echo "FAIL: $*" >&2; exit 1; }
field() { awk -F: -v user="$1" -v n="$2" '$1==user {print $n; found++} END {exit found!=1}' /etc/shadow; }
invoke() ( main "$@" )
today=$(( $(date +%s) / 86400 ))
# Artificial field values cannot authenticate a user.
old_hash="\$6\$testing\$unusable-first-hash"
new_hash="\$6\$testing\$unusable-replacement-hash"
accounts=(ageplain agemfa ageunknown agekey agestrict agelocked ageunlisted agedisabled agehighmin ageinactive)
for user in "${accounts[@]}"; do
    useradd -m -s /bin/bash -p "$old_hash" "$user"
    chage -d "$today" -m 0 -M 99999 "$user"
done
chage -M 45 agestrict
chage -d -1 agedisabled
chage -m 100 agehighmin
chage -d "$((today - 200))" -I 5 ageinactive
usermod -L agelocked
useradd -r -M -s /usr/sbin/nologin -p "$old_hash" ageservice
chage -d "$today" -M 99999 ageservice
mkdir -p /run/sshd /etc/ssh/sshd_config.d
sshd -t
if [[ $(aging_auth ageplain) != plain ]]; then
    printf 'Could not classify the packaged local auth stack.\n' >&2
    if ! plain_ssh_layout; then echo 'Packaged SSH layout was rejected' >&2; fi
    if ! standard_pam_auth; then
        for file in common-auth login sshd sudo su; do
            awk -v name="$file" '!/^[[:space:]]*(#|$)/ {print name, $0}' "/etc/pam.d/$file" >&2
        done
    fi
    die 'stock plain-password classification failed'
fi
touch /home/ageunknown/.google_authenticator
[[ $(aging_auth ageunknown) == unknown ]] || die 'an enrollment marker was treated as plain password auth'
policy=/etc/ssh/sshd_config.d/00-cis-ci.conf
printf 'Match User ageplain\n  PasswordAuthentication yes\n' > "$policy"
[[ $(aging_auth ageplain) == unknown ]] || die 'conditional SSH accepted as globally plain'
printf 'Match=User ageplain\n  PasswordAuthentication yes\n' > "$policy"
[[ $(aging_auth ageplain) == unknown ]] || die 'alternate Match spelling bypassed review'
rm "$policy"
cp /etc/pam.d/common-auth /fixtures/common-auth
printf '\nAUTH required pam_duo.so\n' >> /etc/pam.d/common-auth
[[ $(aging_auth ageplain) == unknown ]] || die 'custom PAM auth accepted as plain'
cp /fixtures/common-auth /etc/pam.d/common-auth
started='2000-01-01 00:00:00 UTC'
[[ $(aging_auth ageplain) == unknown ]] || die 'unloaded config classified as current'
started='2099-01-01 00:00:00 UTC'
users=ageplain,ageunknown,agestrict,agelocked,ageservice,agedisabled,agehighmin,ageinactive,root
opts=(--password-expiry-days 90 --users "$users" --no-animation)
root_age=$(field root 5)
cp /etc/shadow /fixtures/original-shadow
dry=0
invoke --dry-run "${opts[@]}" > /fixtures/plan || dry=$?
[[ $dry == 3 ]] || { cat /fixtures/plan >&2; die "dry run returned $dry"; }
cmp /fixtures/original-shadow /etc/shadow || die 'dry run changed shadow'
[[ ! -e $STATE ]] || die 'dry run created recovery state'
applied=0
invoke --apply "${opts[@]}" > /fixtures/applied || applied=$?
[[ $applied == 3 ]] || { cat /fixtures/applied >&2; die "apply returned $applied"; }
[[ $(field ageplain 5) == 90 ]] || die 'plain password account was not set to 90'
[[ $(field ageplain 2) == "$old_hash" && $(field ageplain 3) == "$today" ]] || die 'apply changed password data'
for user in agemfa ageunknown agekey agelocked ageunlisted ageservice agedisabled agehighmin ageinactive; do
    [[ $(field "$user" 5) == 99999 ]] || die "excluded account changed: $user"
done
[[ $(field agestrict 5) == 45 ]] || die 'existing shorter lifetime was weakened'
[[ $(field root 5) == "$root_age" ]] || die 'root account maximum changed'
if grep -RFq -- "$old_hash" "$STATE"; then die 'recovery state captured a password hash'; fi
run_id=$(awk '/^Recovery run / {print $3}' /fixtures/applied)
[[ -n $run_id ]] || die 'no recovery ID for changed account'
usermod -p "$new_hash" ageplain
chage -d "$((today - 2))" -m 2 ageplain
invoke --restore "$run_id"
[[ $(field ageplain 5) == 99999 && $(field ageplain 4) == 2 ]] || die 'previous maximum age was not restored'
[[ $(field ageplain 2) == "$new_hash" && $(field ageplain 3) == "$((today - 2))" ]] ||
    die 'restore replaced a later password or last-change date'
printf 'AuthenticationMethods publickey\n' > "$policy"
[[ $(aging_auth agekey) == key-only ]] || die 'key-only account not identified'
invoke --apply --password-expiry-days 90 --users agekey
[[ $(field agekey 5) == 99999 ]] || die 'key-only account unexpectedly changed'

cat > "$policy" <<'SSHD'
KbdInteractiveAuthentication yes
AuthenticationMethods publickey,keyboard-interactive:pam
AllowUsers agemfa
SSHD
printf 'auth required pam_google_authenticator.so\n@include common-account\n@include common-session\n' > /etc/pam.d/sshd
ssh-keygen -q -t ed25519 -N '' -f /fixtures/ci-key
install -d -m 700 -o agemfa /home/agemfa/.ssh
install -m 600 -o agemfa /fixtures/ci-key.pub /home/agemfa/.ssh/authorized_keys
printf 'fixture enrollment marker\n' > /fixtures/enrollment-marker
install -m 600 -o agemfa /fixtures/enrollment-marker /home/agemfa/.google_authenticator
sshd -t
[[ $(aging_auth agemfa) == mfa ]] || die 'required, enrolled MFA configuration was not verified'
invoke --apply --password-expiry-days 90 --users agemfa > /fixtures/mfa
grep -Fq 'EXEMPT  agemfa:' /fixtures/mfa || die 'MFA exemption was not reported'
[[ $(field agemfa 5) == 99999 ]] || die 'verified MFA maximum changed'
printf 'ok - conditional password aging changes only eligible named accounts and preserves later credential data\n'

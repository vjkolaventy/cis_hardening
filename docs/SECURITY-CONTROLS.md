# Security control coverage and operator checks

Aureum CIS Hardening 2.0 implements a limited set of host controls. The table maps reported review items to the script behavior and the checks that remain with the system owner. A `REVIEW` finding is not proof of an exploitable vulnerability; it means the script cannot safely decide or complete the work without local context.

Supported targets are Debian 12/13 and Ubuntu 22.04/24.04/26.04 LTS. Writes require a supported systemd host or VM. Proxmox hosts and containers are audit-only. Audit mode is read-only; dry-run inspects the host and prints the chosen plan without changing it. Apply is explicit and may still stop with a finding or error.

## Host controls

| Control | Review finding and implementation/check | Residual manual work |
| --- | --- | --- |
| `sysctl` | Reviews a managed kernel/network baseline and live values, including interface-specific redirect and source-route settings. Apply writes `/etc/sysctl.d/90-cis-hardening.conf` and sets the selected values. The default `server` role refuses apply when IPv4 or IPv6 forwarding is active or cannot be verified. | Choose `--role router` only for an intentional router. Review interface-specific exceptions, application/network behavior, and reboot persistence. Separate platform operations can stage IPv6 disablement or selected module blocks for next boot. |
| `permissions` | Checks root ownership and bounded modes for account databases, sudoers files, and SSH server configuration. Apply snapshots metadata and corrects the listed files only after rejecting unsafe symlinks or paths. | Review custom access-control tooling, ACLs, nonstandard file layouts, and any local policy that depends on broader read access. |
| `auditd` | Checks the audit service and kernel state and manages identity-file watch rules in `/etc/audit/rules.d/50-cis-hardening.rules`. Optional `--audit-logs N` enables log rotation settings when `auditd` is selected. Immutable kernel audit policy may require a reboot before staged rules load. | Confirm audit storage capacity, retention, forwarding, alerting, and organizational event requirements. Configure log rotation only after evaluating disk sizing and existing auditd settings. |
| `fail2ban` | Checks for the packaged Fail2ban tools, active service, SSH listeners, jail status, configured ports, and live SSH action port coverage. Apply writes an SSH jail using the systemd backend to `/etc/fail2ban/jail.d/90-cis-hardening.local`. If the CrowdSec firewall bouncer is active, apply defers adding the Fail2ban firewall action. | Install and activate Fail2ban before selecting this control. Validate its firewall backend, ban duration, allowlists, external SSH ports, and monitoring against the host's actual firewall. If CrowdSec is installed, verify that host SSH logs are acquired and that a firewall remediation bouncer is active; a Traefik integration protects proxied web traffic and does not cover SSH. Review overlapping or duplicate IP ban decisions when both tools are present. |
| `pwquality` | Checks that the pwquality library and tools exist, and that `pam_pwquality.so` is active in the common password stack. It probes the library with a synthetic strong password and confirms a weak input is rejected; this does not exercise an actual account password-change path. Apply writes a managed drop-in with minimum length, class, difference, repeat, and root enforcement settings and repeats both library probes. PAM module arguments that may override the library policy produce a review finding. | Activate and review the distribution PAM profile and control order. Check whether `/etc/security/pwquality.conf` overrides the drop-in, test account workflows, and verify local password policy. No PAM stack is rewritten automatically. |
| `updates` | Configures APT periodic package-list refresh and unattended upgrades and checks effective APT settings and timer state. It prints effective origin matching rules and flags security-origin coverage for review. | Confirm the security pocket and allowed origins for the installed suite, package pinning, vendor repositories, reboot policy, maintenance windows, and application compatibility. On Ubuntu, verify Ubuntu Pro entitlement and ESM coverage where needed. The control cannot certify vendor package support or that every dependency receives security fixes. |
| `clamav` | If scanner tooling is installed, apply creates a daily systemd scan of `/home` and `/var/tmp` with cross-filesystem traversal disabled. It checks timer state and signature-refresh service state. | Review scan results in the journal and configure alert delivery to a monitored destination. Confirm scan paths, load impact, exclusions, signature update health, and response procedures. Email transport is not configured. |
| `aide` | Checks whether AIDE and its baseline exist. Apply checks the packaged `dailyaidecheck.timer` where available; on Ubuntu 22.04 (Jammy), it checks the packaged `/etc/cron.daily/aide`, active cron service, package enablement, and `run-parts` eligibility. | Establish a trusted state, then use the separate `--apply --init-aide` operation to create the baseline. Initialization refuses to overwrite an existing baseline. Validate the generated database and protect it from the host being monitored. Plan authorized database updates and alert review. Configuration restore preserves the AIDE baseline; manage it separately. |

Run one or more controls with `--controls`; the default apply set is `sysctl,permissions`. Audit checks can return `REVIEW` for absent packages or prerequisites instead of installing them. `--install-tools` is a separate, explicit package operation.

## Access operations

Access changes are separate from the host controls and require `--apply`, a non-root sudo administrator, and execution from a real SSH session. The script creates a protected transaction record and starts a five-minute rollback watchdog.

| Operation | Script behavior | Required operator check |
| --- | --- | --- |
| `--access ssh` | Verifies the named account's standard authorized key and applies a key-only SSH administration drop-in. It validates SSH configuration and reloads the service. | Keep the current session open. Open a second SSH session using the named account and key; confirm with `--confirm-access RUN_ID` only after login succeeds. The script checks the effective SSH route and service configuration, but local `Match` rules, included configuration, forced-command keys, automation, and break-glass accounts still need review. |
| `--access mfa` | Applies the key plus keyboard-interactive PAM policy after validating the active or proposed OTP-only SSH PAM stack and enrollment for every explicitly allowed SSH account. | Test the enrolled factors and a second login before confirmation. Use the separate enrollment task for each account. A standard SSH common-auth include may be converted after validation and explicit confirmation under the access watchdog. |
| `--access firewall` | Requires active UFW, a scoped source CIDR, an active SSH service, and verified listeners; it adds SSH allow rules for those ports and reloads UFW. It does not enable or reset UFW. | Confirm from a new TCP SSH connection originating inside the exact allowed source CIDR; the script checks that the UFW SSH rule matches that CIDR and connection port. Review existing rules, IPv4/IPv6 behavior, cloud firewalls, and out-of-band access. |

Confirm a pending access change from a new TCP session using the same sudo administrator. For a firewall access change, that session must originate within the exact allowed CIDR, and the script verifies a matching source-specific UFW rule for its SSH port. Otherwise, the watchdog attempts to restore the tracked configuration after five minutes. It does not reboot the host. A manual `--restore RUN_ID` restores files and runtime state recorded for that v2 run, newest run first. Recovery is retryable if interrupted. It is not a system snapshot and cannot reverse package transactions, undo out-of-band changes, restore untracked state, or guarantee recovery from storage failure, power loss, or a broken boot. An interrupted in-progress host transaction blocks new apply operations until it is completed or restored. Preserve a console path and tested backups. Validate SSH key-only and MFA operations in the target VM's actual network path, PAM stack, enrolled-account set, and hypervisor/cloud firewall setup. The watchdog is not a substitute for VM console recovery. Package-maintainer reboot requests are reported for an operator to schedule; the script does not reboot.

## Optional 90-day password maximum age

This is a separate, opt-in operation; it is never part of the default controls or applied to every account. Review named accounts first with a read-only dry-run:

```bash
sudo ./cis_hardening.sh --dry-run --password-expiry-days 90 --users alice,bob
sudo ./cis_hardening.sh --apply --password-expiry-days 90 --users alice,bob
```

The account list is an operator attestation that each named user has no MFA on upstream or uninspected sign-in paths, such as a VPN, identity provider, or desktop login. The script can classify only supported local SSH/PAM configuration. It changes the maximum password age only for eligible local human accounts whose recognized SSH/PAM path is plain password authentication. It does not set an account-wide policy or change password hashes or last-change dates.

Required, verified SSH OTP MFA accounts are exempt. Key-only accounts and locked, system, or already-expired accounts are skipped. Accounts with custom or conditional authentication, unknown MFA state, unsupported account metadata, unset/forced-change dates, or a minimum-age policy above 90 days are left unchanged and reported for review. Existing limits of 90 days or less are preserved. For an older password, the script warns that it may be due immediately; if the inactivity setting would immediately block access after expiry, it leaves the limit unchanged for review. PAM module arguments that override policy also require an operator check.

Apply uses `chage -M 90` and verifies that the UID and last-change date remain unchanged. Recovery restores only the prior maximum-age value when the account UID still matches and the current maximum is still 90; it refuses independently changed state. It never restores a password hash or last-change date. Confirm account access and coordinate a password-change notice before applying this policy.

See the [v1 task catalog](../README.md#additional-v1-controls) for console UFW setup, boot-time controls, account operations and their recovery limits.

## Package and baseline operations

- Legacy cleanup purges selected installed members of the six-name legacy list. Unused cleanup removes selected installed APT autoremove candidates. Both provide auto and manual selection, simulate the final transaction and require typed confirmation. Package recovery is separate from configuration restore.

- `--apply --install-tools` refreshes APT indexes, shows an APT simulation, then requires interactive approval before installation. APT is invoked with package removals disabled. The minimal set supports the listed host controls: auditd, needrestart, AIDE, ClamAV, AppArmor utilities, unattended-upgrades, CrackLib runtime and wordlist, password-quality tools, and Lynis; Debian also adds its package-support inventory tool. Fail2ban and its systemd integration are added unless the CrowdSec firewall bouncer is already active. No external package repository or install script is added.
- After the package transaction, needrestart runs in batch/list-only mode to report kernel and service restart needs. This report does not restart services or reboot the host. `NEEDRESTART_SUSPEND=1` is scoped to the package transaction so needrestart does not trigger its own restart workflow; package maintainer scripts may still restart services. Review findings and schedule needed restarts or reboot.
- If CrowdSec is active without an active firewall bouncer, the script keeps Fail2ban available and asks the operator to verify host SSH acquisition and enforcement. An active Traefik integration does not provide SSH remediation. The script does not assert that CrowdSec and Fail2ban are universally incompatible; review which service owns firewall bans and any overlapping decisions.
- `--apply --upgrade` simulates then interactively approves the APT upgrade with removals disabled. Package changes are not rolled back by `--restore`; take a recoverable system backup and follow application/vendor maintenance procedures. The script reports a package reboot marker and uses needrestart in list-only mode; that report does not restart services. Package maintainer scripts may restart services, and the script does not reboot the host.
- `--apply --init-aide` initializes an AIDE database. Run only after confirming the system is trusted. This baseline is not reverted by transaction recovery.

These operations need working package sources and may require operator action if dependencies, package support, or service compatibility is uncertain. Do not infer security support from package installation success.

## v1 migration and legacy configurations

The audit checks known v1 paths and marked configuration blocks, including the former sysctl and SSH drop-ins, module and netfilter files, module-lock service, and managed blocks in common PAM, GRUB, fstab, pwquality, and Fail2ban files. When it finds these artifacts, audit reports their paths. Apply stops and asks the operator to reconcile them before retrying.

Compare each artifact with the backup made by the earlier v1 script and inspect effective settings and service behavior. The v2 tool does not automatically convert or remove all v1 settings. Its transaction recovery only knows files and runtime settings recorded by a v2 run. Removing a v1 marker or drop-in does not undo prior account, package, boot, PAM, firewall, mount, USB, or kernel-module changes. In particular, do not assume that restoring the old sysctl/SSH files alone restores login or boot behavior.

## Platform and application boundaries

- **Proxmox:** host audit only; write operations are refused on the Proxmox host. For a supported Debian/Ubuntu guest VM, check guest networking, firewall rules, console access, guest-agent dependencies, and snapshots.
- **Docker:** container audit only; do not apply host controls inside containers. Apply on a supported host or VM after considering namespaces, mounted filesystems, container networking, daemon policy and runtime dependencies.
- **MongoDB:** no database user, authorization, TLS, replica-set, auditing, backup, or vendor-repository hardening is performed. Review MongoDB's vendor guidance, package support channel, listening ports, backups, upgrade compatibility, and maintenance procedure separately.

## Compliance and support limits

This control set is not a complete CIS Benchmark implementation and does not certify compliance. Applicability, benchmark edition/level, exceptions, evidence collection, and service-specific controls require independent review. Read the actual findings and verify them against the local security policy.

For Debian, check the support lifecycle for the release and installed packages, including packages maintained outside the main archive. For Ubuntu, confirm the release's support phase, configured security pockets, Ubuntu Pro entitlements for ESM Apps/Infra or Universe packages, and third-party vendor support. The script can flag missing cached security origins or request a support review; it cannot guarantee a support contract, repository freshness, vendor response, or future update availability.


## Authoritative references

Use the version and profile applicable to the host; these links are reference material for operator review, not a declaration that this script implements every control:

- [CIS Debian Linux Benchmark](https://www.cisecurity.org/benchmark/debian_linux) and [CIS Ubuntu Linux Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux) describe the full benchmark resources and editions.
- [Debian releases](https://www.debian.org/releases/), the [Debian security FAQ](https://www.debian.org/security/faq.en.html), and the [Debian Security Tracker](https://security-tracker.debian.org/tracker/) provide release lifecycle and package-specific security status. The [unattended-upgrades package documentation](https://packages.debian.org/stable/admin/unattended-upgrades) describes Debian's packaged automation.
- [Ubuntu release cycle](https://ubuntu.com/about/release-cycle) and [Ubuntu Expanded Security Maintenance](https://ubuntu.com/security/esm) describe Ubuntu support phases and ESM coverage.
- [needrestart manual](https://manpages.debian.org/trixie/needrestart/needrestart.1.en.html) documents its batch and list-only modes.
- [CrowdSec remediation components](https://docs.crowdsec.net/docs/bouncers/intro/), [firewall bouncer](https://docs.crowdsec.net/docs/bouncers/firewall/), and [Traefik bouncer](https://docs.crowdsec.net/u/bouncers/traefik/) describe the engine/bouncer distinction and service scope.
- [MongoDB's security checklist for self-managed deployments](https://www.mongodb.com/docs/manual/administration/security-checklist/) covers database-specific measures outside this host script.

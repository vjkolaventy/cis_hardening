# Aureum CIS Hardening

[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Aureum CIS Hardening is a Bash tool for reviewing and selectively applying a set of Linux host security controls. It is inspired by [ovh/debian-cis](https://github.com/ovh/debian-cis) and [captainzero93/security_harden_linux](https://github.com/captainzero93/security_harden_linux). It preserves the project attribution and GPL license; see [LICENSE](LICENSE).

## Supported systems

The script accepts Debian 12 and 13, and Ubuntu 22.04, 24.04 and 26.04 LTS. Ubuntu 18.04 and 20.04 are not supported targets. Each system must have the required packaged tools and a supported systemd host environment for changes.

Audit mode can inspect supported OS installations in containers and on Proxmox hosts. Apply operations are limited to supported systemd hosts and VMs; the script refuses write mode on Proxmox hosts and containers. Use a disposable VM or a tested snapshot before changing a production server.

Ubuntu package availability and security coverage depend on the configured Ubuntu security pocket, Ubuntu Pro entitlements for ESM and Universe packages, and any third-party repositories. Debian package support also depends on the installed release and package source. Review the current support status and vendor update process for every package and repository used by your service. The script does not guarantee that vendor packages are supported or receiving security updates.

## Start with a read-only review

Fetch the script from the branch or release you intend to review, inspect it, and then run:

```bash
chmod 0755 cis_hardening.sh
sudo ./cis_hardening.sh --audit
```

With redirected input or output, audit is the default. Audit does not change host configuration. It reports findings with the `REVIEW` label. A completed audit can return status 3 when findings, missing prerequisites or operator checks remain. Exit status 0 means the requested operation completed without reported review items; it is not a compliance certification.

Use dry-run to show the selected apply plan while inspecting the host:

```bash
sudo ./cis_hardening.sh --dry-run
sudo ./cis_hardening.sh --dry-run --role router --controls sysctl,permissions
```

Dry-run does not change host configuration. It cannot prove that a future change will work in every service or network topology.

## Apply selected host controls

Apply explicitly. The default apply set is `sysctl,permissions`; select other controls only after reviewing their impact:

```bash
sudo ./cis_hardening.sh --apply
sudo ./cis_hardening.sh --apply --controls sysctl,permissions,auditd,fail2ban,pwquality,updates
```

Available controls are `sysctl`, `permissions`, `auditd`, `fail2ban`, `pwquality`, `updates`, `clamav`, and `aide`. See [docs/SECURITY-CONTROLS.md](docs/SECURITY-CONTROLS.md) for what each control checks, changes, and leaves for an administrator to verify.

The default role is `server`. Use `--role router` for a host that intentionally routes traffic. Before apply, check service listeners, console or out-of-band access, backups, application health, and any host-specific policy. Use the separate console UFW setup task to enable an inactive firewall. Its firewall access operation only adds SSH allow rules to an already active UFW firewall.

## Access changes and recovery

SSH, MFA, and firewall access changes are separate, explicit operations. They require `--apply`, a non-root `--admin` account with sudo, and a real SSH administrator session. A five-minute watchdog restores the tracked access configuration unless a second SSH session confirms the run ID. Keep that second session available and verify the new access path before confirming.

For example, after the script prints a run ID, open a second SSH session and confirm from the same sudo administrator account:

```bash
sudo ./cis_hardening.sh --confirm-access RUN_ID
```

To restore tracked configuration and runtime settings from a completed or pending v2 run:

```bash
sudo ./cis_hardening.sh --restore RUN_ID
```

Recovery is limited to the state recorded for that v2 run; it is not a system snapshot. It does not roll back installed or upgraded packages or undo changes made outside the run. AIDE initialization refuses to overwrite an existing baseline, and configuration restore preserves the AIDE baseline. An interrupted in-progress transaction blocks new apply operations until completed or restored. Retain console access and backups. Review the recovery limits in the security controls guide before applying changes.

MFA enforcement requires verified key and OTP enrollment for every account in an explicit SSH AllowUsers list. Enroll the invoking account from Additional v1 controls. For a standard SSH PAM common-auth include, the access operation can preview an OTP-only replacement, validate it, and install it under the SSH rollback watchdog after explicit confirmation. The key-only SSH policy can interrupt automation or accounts that rely on passwords; verify an existing administrator public key first.

## Optional 90-day password maximum age

Password aging is off by default. Review an explicit list of local human accounts first, then apply only to the named accounts:

```bash
sudo ./cis_hardening.sh --dry-run --password-expiry-days 90 --users alice,bob
sudo ./cis_hardening.sh --apply --password-expiry-days 90 --users alice,bob
```

The account list attests that upstream or uninspected MFA paths have been ruled out. The tool changes only the maximum-age limit for accounts with recognized plain-password SSH/PAM login; verified SSH OTP accounts are exempt. Key-only, locked, expired, custom/unknown-auth, and stricter existing policies are left unchanged or reported for review. A password already older than 90 days may be due immediately. Recovery restores only the prior maximum-age limit when the recorded account UID and current limit still match. See [docs/SECURITY-CONTROLS.md](docs/SECURITY-CONTROLS.md) for account selection, PAM limits, and recovery details.

## Optional package and integrity operations

These operations require explicit apply mode:

```bash
sudo ./cis_hardening.sh --apply --install-tools
sudo ./cis_hardening.sh --apply --upgrade
sudo ./cis_hardening.sh --apply --init-aide
```

Install and upgrade refresh APT indexes, simulate the transaction, and prohibit package removals. The separate cleanup operations below preview removals and require interactive approval. Package transactions have no package rollback. Package maintainer scripts may restart services during install or upgrade, and the optional upgrade can affect application dependencies and availability. Afterward, needrestart runs in batch/list-only mode to report service and kernel restart needs. The script does not itself restart services or reboot, but review package-maintainer effects and schedule any needed maintenance with the service owner.

The install-tools set supplies dependencies for the listed controls, including `needrestart`, auditd, AIDE, ClamAV, AppArmor utilities, unattended-upgrades, password-quality tools, and Lynis. Debian also installs its package-support inventory tool. Fail2ban and its systemd integration are added unless the host CrowdSec firewall bouncer is active; in that case, verify CrowdSec's SSH log acquisition and firewall enforcement. A Traefik bouncer covers proxied web traffic, not SSH. When both CrowdSec and Fail2ban are present, review whether their firewall decisions overlap.

AIDE initialization creates an integrity baseline. Run it only after establishing that the host is in a trusted state. Configuration restore preserves the baseline; initialization refuses to overwrite an existing one. ClamAV scheduling records results in the system journal; delivery to a monitored destination must be configured separately.

## Additional v1 controls

Select **Additional v1 controls** to run one task at a time. Each choice has a matching CLI plan, for example `./cis_hardening.sh --dry-run --platform ipv6`.

| Task | What Apply does |
|---|---|
| `ipv6` | Stages IPv6 disablement for all, default and loopback interfaces at next boot. |
| `modules`, `usb-storage` | Blocks the chosen modules or USB storage driver and rebuilds the initramfs for the next boot. |
| `ufw` | From a local/VM console, retains existing rules, adds detected SSH ports and selected TCP/UDP ports, sets defaults and enables logging and UFW. |
| `apparmor`, `chrony` | Installs the relevant tooling and activates selected AppArmor profiles or the Chrony service. |
| `chkrootkit`, `lynis` | Configures the packaged daily chkrootkit check or installs and runs a Lynis system audit. |
| `root-login`, `restrict-su` | Locks the root password and denies root SSH login, or restricts su to wheel or sudo members. |
| `grub` | Adds boot-time auditing through a GRUB drop-in and restricts access to grub.cfg. Existing kernel arguments are preserved. |
| `enroll-otp` | Runs Google Authenticator enrollment as the invoking sudo account. Use Configure access → MFA for SSH enforcement and second-session verification. |
| `misc` | Sets console and network login banners, suppresses PAM MOTD, configures persistent journaling and limits core dumps in new PAM sessions. |

Tracked configuration files can be restored by run ID. Package changes, account locks, group membership, OTP enrollment and AppArmor profile-mode changes require separate recovery. Staged boot changes take effect after reboot. Configure and test access via console before locking accounts.

## Package cleanup

Choose **Remove legacy packages** or **Remove unused dependencies**, then **Auto** or **Manual**. Auto selects the category candidates. Manual shows installed package names and versions, with Space to toggle rows. **Select all** checks the full list and lets you deselect exceptions. Review the APT simulation, including any dependent packages, before typing `REMOVE`.

Legacy cleanup purges the selected packages and their packaged configuration. Unused cleanup removes packages that APT lists in its autoremove simulation. Review-only examples:

```bash
./cis_hardening.sh --dry-run --remove-legacy auto
./cis_hardening.sh --dry-run --remove-unused manual
```

## Terminal menu

Run `sudo ./cis_hardening.sh` in a terminal to open the menu. The menu uses `dialog` when installed (`sudo apt install dialog` on Debian/Ubuntu). Use the arrows to move, Space to toggle checklist rows, Enter to accept, and Cancel or Esc to go back. Minimal hosts use the built-in keyboard menu, where `a` checks all rows in a checklist. After a run, press Enter to return. Changes use the same validation and confirmation steps as before.

Results pair a symbol and a status label with the details. Green PASS identifies successful checks, orange REVIEW calls for inspection, red DRIFT identifies a confirmed configuration difference, and red ERROR marks an operation failure. DRIFT and REVIEW both count toward the review total. Set `NO_COLOR=1` for plain colors or use `--no-animation` to disable the spinner.

An explicit operation such as `--audit` runs directly and returns its exit status. With no arguments and redirected input or output, the script runs a read-only audit. `--interactive` explicitly requires a terminal.

## Existing v1 installations

The v2 audit identifies known v1 configuration files and managed blocks. Apply refuses to proceed when those legacy artifacts are present, so review the reported paths and compare them with the backups made by v1 before deciding how to migrate or remove them. V2 does not automatically migrate or reverse all v1 behavior. In particular, prior PAM, boot, filesystem, firewall, module, USB, package, and user-account changes may remain after removing a v1 drop-in. The v2 `--restore` command only restores state recorded by a v2 run.

## Service-specific planning

- **Proxmox:** use audit mode on the Proxmox host. Apply is refused there. For a Debian or Ubuntu guest VM, retain hypervisor console access and test in a snapshot; guest firewall, network and guest-agent dependencies need local review.
- **Docker:** audit containers for visibility only. Do not apply host-hardening changes inside containers. Apply to a supported host or VM after checking container networking, mounted filesystems, runtime requirements and daemon-managed settings.
- **MongoDB:** the script does not configure MongoDB access control, TLS, replica-set security, database auditing, backup policy, or MongoDB vendor repositories. Review MongoDB's own guidance for those controls. Confirm database ports, package origin, maintenance window, backup recovery and support lifecycle before enabling unattended upgrades or running an explicit package upgrade.

The controls are a limited host-hardening aid, not a complete CIS Benchmark implementation, compliance certification, or substitute for a security assessment. The operator remains responsible for validating applicability, exceptions, service behavior, and residual findings.

## References

Use the benchmark edition and profile that apply to the host. These references provide the full guidance; this script does not implement or certify every item:

- [CIS Debian Linux Benchmark](https://www.cisecurity.org/benchmark/debian_linux) and [CIS Ubuntu Linux Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux)
- [Debian release lifecycle](https://www.debian.org/releases/), [Debian Security FAQ](https://www.debian.org/security/faq.en.html), and [Debian Security Tracker](https://security-tracker.debian.org/tracker/)
- [Ubuntu release cycle](https://ubuntu.com/about/release-cycle) and [Ubuntu ESM](https://ubuntu.com/security/esm)
- [MongoDB security checklist](https://www.mongodb.com/docs/manual/administration/security-checklist/)
- [needrestart manual](https://manpages.debian.org/trixie/needrestart/needrestart.1.en.html)
- [CrowdSec remediation components](https://docs.crowdsec.net/docs/bouncers/intro/), including the [firewall bouncer](https://docs.crowdsec.net/docs/bouncers/firewall/) and [Traefik bouncer](https://docs.crowdsec.net/u/bouncers/traefik/)

## Command reference

```
cis_hardening.sh [--audit | --dry-run | --apply] [--role server|router]
                 [--controls LIST] [--audit-logs 2..99]
                 [--no-animation] [--interactive]
cis_hardening.sh --apply --access ssh|mfa|firewall --admin USER [--source CIDR]
cis_hardening.sh --confirm-access RUN_ID
cis_hardening.sh --restore RUN_ID
cis_hardening.sh --apply --install-tools | --apply --upgrade | --apply --init-aide
cis_hardening.sh --dry-run|--apply --password-expiry-days 90 --users alice,bob
cis_hardening.sh --help | --version
```

`--audit-logs` is an opt-in auditd rotation setting and requires `auditd` in the control list. See `--help` for exit statuses and argument constraints.

Copyright (c) 2025 Aureum Network Private Limited. Contributors: Vijay Kolaventy, Abhishek Bandla. Distributed under GPL-3.0-or-later; see [LICENSE](LICENSE).

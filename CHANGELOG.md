# Changelog

## 2.0.0 — December 2026

A rewrite. v1 asked a series of yes/no questions and then applied fixed hardening steps; v2 audits each control, shows what it would change, and can put everything back.

### New

- **Mission Control**: a full-screen terminal interface in pure Bash. Arrow keys to move, Space to select, Enter to act. Works over SSH in a terminal of 100 × 28 or larger.
- **226 controls** following CIS Debian Linux 12 v2.0.0, Debian 13 v1.1.0 and Ubuntu 22.04 v3.0.0 / 24.04 v2.0.0 / 26.04 v1.0.0, with Level 1 / Level 2 and Server / Workstation profiles, plus optional extras.
- **Read-only audit** (`--audit`) with a score, and a **dry run** (`--dry-run`) that prints every file diff and command without changing anything.
- **Backups, Restore and Change**
  - a compressed snapshot of all of `/etc` before every Apply (newest 9 kept, plus the very first)
  - undo a whole run, or a single setting, without touching the others
  - your own values for 22 SSH, password and timeout settings
  - packages removed by the script can be reinstalled; packages it installed can be removed
  - when an Apply removes packages you choose: keep their configuration and data, or remove them permanently
- **Two-factor login** for SSH password logins, with setup offered at each login until it is done.
- **Disk-space warnings**, log-retention tuning and optional **remote logging** (TCP, UDP or TLS).
- **Settings are remembered** in `/etc/cis-hardening.conf`, including the profile you used.

### Safety

- SSH changes are validated with `sshd -t` before they take effect; the firewall allows the port sshd really listens on before it is enabled.
- Controls with side effects are never selected for you, and a control that is in use on the machine (IP forwarding, IPv6 router advertisements) is not pre-selected.
- SSH forwarding is switched off by name as well as with `DisableForwarding` (CVE-2025-32728 in OpenSSH before 10.0).
- Kernel network settings are also set on interfaces that already exist, and are not reset by UFW's own sysctl file.

### Changed from v1

- The question-and-answer flow of v1 is replaced by the interface and the command-line options.
- Control X.1 detects and undoes v1 settings that could break systems (for example `vfat` or `squashfs` blacklisted, `nousb` on the kernel command line). See "Upgrading from v1.0" in the README.
- Supported systems are now Debian 12 / 13 and Ubuntu 22.04 / 24.04 / 26.04 LTS.

### Known limits

- Most testing so far has been on Ubuntu 24.04. Try it on a test machine first.
- A few steps cannot be undone automatically: AppArmor profiles switched to enforce, accounts locked for having an empty password, an AIDE database that was already built, and anything that needs a reboot to leave the running kernel.

## 1.x

The original menu-driven script. Not maintained.

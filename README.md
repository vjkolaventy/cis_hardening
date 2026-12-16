<table width="100%" border="0" cell-spacing="0" cellpadding="10" align="center" bgcolor="#FFFFFF" style="border: none;">
  <tr align="center" bgcolor="#FFFFFF"><td colspan="3"><img align="center" src="https://github.com/user-attachments/assets/c469f501-b62c-4b0d-b46f-590dd4eab013" /></td></tr>
  <tr align="center" bgcolor="#FFFFFF">
    <td><img src="https://komarev.com/ghpvc/?username=vjkolaventy&label=+++Views:&color=orange&style=flat" alt="views" /></td>
    <td><img src="https://img.shields.io/badge/%20%20Version-v2.0-green&style=flat" /></td>
    <td><img src="https://img.shields.io/badge/License-GPLv3-blue.svg" /></td>
  </tr>
  <tr align="center">
    <td><img src="https://img.shields.io/badge/bash_script-%23121011.svg?style=for-the-badge&logo=gnu-bash&logoColor=white" /></td>
    <td><img src="https://img.shields.io/badge/Debian-D70A53?style=for-the-badge&logo=debian&logoColor=white" /></td>
    <td><img src="https://img.shields.io/badge/Ubuntu-E95420?style=for-the-badge&logo=ubuntu&logoColor=white" /></td>
  </tr>
</table>

<h3 align="center">AUREUM CIS HARDENING v2 · MISSION CONTROL</h3>
<p align="center">Interactive CIS benchmark audit, dry-run and hardening for Debian 12 / 13 and Ubuntu 22.04 / 24.04 / 26.04 LTS — one Bash file, no dependencies.</p>

<p align="center"><sub>An independent open-source project — not affiliated with or endorsed by the Center for Internet Security. See <a href="#status-disclaimer-and-trademarks">Status, disclaimer and trademarks</a>.</sub></p>

![Aureum CIS Hardening: scan, browse the controls, pick a profile, dry run and read the plan](docs/img/demo.gif)

## Why this one

- **One file, nothing to install.** Pure Bash. Download it, read it, run it.
- **You see every control before anything changes.** Each one says why it matters, what Apply would change and what it might break.
- **A dry run shows the exact plan**: every file diff and every command, with nothing changed.
- **Everything can be put back.** A snapshot of `/etc` before every Apply, undo for a whole run or a single setting, and reinstall for removed packages.
- **It is careful about lock-outs.** SSH changes are validated before they take effect, the firewall always allows your SSH port first, and controls with side effects are never selected for you.

It is made for one machine at a time with a person at the keyboard. For audit-only reports, [Lynis](https://github.com/CISOfy/lynis) is a good companion; for a fleet, configuration management or OpenSCAP is the better tool.

## What's new in v2

- **Mission Control** — a full-screen, colourful terminal UI written in pure Bash. Move with the arrow keys, select with <kbd>Space</kbd>, act with <kbd>Enter</kbd>. Animated splash scan, live score gauge, split-pane details for every control, an animated apply screen with a live log.
- **Read-only audit** (`--audit`) and **dry run** (`--dry-run`) — the dry run prints the exact diff of every file and every command, and changes nothing.
- **Updated to the current CIS benchmarks** — controls follow the layout of CIS Debian Linux 12 v2.0.0, Debian 13 v1.1.0 and Ubuntu 22.04 v3.0.0 / 24.04 v2.0.0 / 26.04 v1.0.0.
- **Profiles** — Level 1 / Level 2, Server / Workstation, switchable in the UI or with `--profile`.
- **Backups, Restore and Change** — every Apply first saves all of `/etc` as a compressed snapshot in `/root/cis-hardening-backups` and backs up each changed file. Afterwards you can undo a whole run, undo a single setting, set your own value for SSH, password and timeout settings, and reinstall or remove packages (see [Backups, Restore and Change](#backups-restore-and-change)).
- **Lock-out protection** — SSH changes are validated with `sshd -t` and rolled back if invalid; UFW always allows the port sshd really listens on before it is enabled; controls with side effects are never pre-selected when the feature looks in use (e.g. IP forwarding on a Docker host).

## Quick start

```bash
wget -O cis_hardening.sh https://raw.githubusercontent.com/vjkolaventy/cis_hardening/main/cis_hardening.sh
chmod +x cis_hardening.sh

sudo ./cis_hardening.sh             # Mission Control (interactive)
sudo ./cis_hardening.sh --audit     # read-only report, exit code 3 if anything fails
sudo ./cis_hardening.sh --dry-run   # exact plan, nothing changed
```

Run it with `sudo` from your normal admin account (not a root login) — the script uses `$SUDO_USER` to keep you in the SSH allow-group and to refuse root-locking or key-only SSH when that would lock you out. The terminal must be at least 100×28.

To check your download, compare `sha256sum cis_hardening.sh` with the checksum on the [release page](https://github.com/vjkolaventy/cis_hardening/releases) of the version you fetched (each release lists the download link for exactly that version).

> **WARNING:** Hardening changes how people and programs can log in. Take a snapshot or backup, keep a second session (or console access) open, and dry-run first. Use at your own risk.

### Keys

| Key | Action |
|---|---|
| <kbd>↑</kbd> <kbd>↓</kbd> <kbd>PgUp</kbd> <kbd>PgDn</kbd> | move through sections and controls |
| <kbd>←</kbd> <kbd>→</kbd> | fold / unfold a section |
| <kbd>Space</kbd> | select a control — on a section header, select all failing controls in it |
| <kbd>Enter</kbd> | section: fold · control: actions menu (re-check, dry-run or apply just this one) · button: activate |
| <kbd>Tab</kbd> | jump to the button bar (Profile · Settings · Audit · Dry run · Apply · Help · Quit). Once the script has changed the machine, **Restore** and **Change** appear next to Apply. |
| <kbd>p</kbd> <kbd>s</kbd> <kbd>a</kbd> <kbd>d</kbd> <kbd>h</kbd> <kbd>q</kbd> | the highlighted first letter of each button: profile · settings · audit · dry run · help · quit |
| <kbd>r</kbd> <kbd>c</kbd> | restore · change |
| <kbd>/</kbd> <kbd>l</kbd> | find a control · show controls outside your profile |
| Apply | no shortcut key on purpose: <kbd>Tab</kbd>, move right to the orange Apply button next to Dry run, <kbd>Enter</kbd>. The first time, untouched settings are shown for a last check before the confirmation. |
| <kbd>n</kbd> (in a plan or report) | jump to the next control that had a problem |

**Settings → Admin account** lists every account with root rights (UID 0, the `sudo`, `wheel` and `admin` groups, and sudoers rules) and lets you choose which one is your admin account. If a dry run or apply hits a problem, the plan lists the affected controls first, with the reason.

Status icons: ✔ pass · ✘ fail · ◆ review (manual check) · ○ not applicable · ↻ configured, active after reboot · ⚠ has side effects.

<p>
<img src="docs/img/splash.png" width="49%" />
<img src="docs/img/apply.png" width="49%" />
</p>

![Dry-run plan](docs/img/dry-run-plan.png)

### Command line

```text
--audit | --dry-run | --apply [--yes] | --list
--list-runs       history of runs on this machine (profile used, score, snapshots)
--list-changes    settings this script changed, and packages it added or removed
--restore RUN_ID  put back every file one run changed
--restore-snapshot FILE [--all-etc]
                  put back the files this script changed (or all of /etc) from a snapshot
--undo IDS|all    undo single settings, e.g. --undo 5.1.13,5.4.3.2   (--dry-run previews it)
--set ID:KEY=V    your own value for a setting, e.g. --set 5.1.13:logingracetime=30
--package-removal keep (default) | purge
--reinstall-package NAMES | --remove-package NAMES
-p, --profile     l1-server (default) | l2-server | l1-workstation | l2-workstation
-c, --controls    failing (default) | all | comma list of IDs or sections, e.g. 5.1,3.3,X.2
--email ADDR      alerts for Fail2Ban / auditd / chkrootkit (default root)
--ports LIST      extra UFW ports, e.g. 80/tcp,443/tcp,51820/udp
--ssh-group NAME  SSH allow-group (default sshusers)
--admin USER      your non-root admin account (default: the user who ran sudo)
--log-tuning V    auto (default) | journal=500,days=60,rotate=weekly,keep=8
--audit-logs V    keep (default, CIS) | rotate | rotate:MB
--remote-log V    HOST[:PORT][/tcp|udp|tls] | off (default)
--outgoing P      UFW outgoing policy: allow (default) | deny
--report FILE     also write the audit / plan to a plain-text file
--force           allow apply on an unsupported OS or in a container
```

Unattended example: `sudo ./cis_hardening.sh --apply --yes --profile l1-server --controls 3.3,5.1,5.3`

## What it covers (226 controls)

| Section | Highlights |
|---|---|
| **1 Initial Setup** (34) | unused filesystem modules, mount options for /tmp, /dev/shm, /home, /var…, AppArmor, GRUB permissions, ASLR, ptrace, core dumps, banners |
| **2 Services** (37) | unneeded servers and clients, single time-sync daemon, cron permissions and allow-lists |
| **3 Network** (17) | wireless/Bluetooth, DCCP/TIPC/RDS/SCTP, all CIS network sysctls |
| **4 Host Firewall** (6) | UFW installed, active, loopback rules, default deny, open-port review |
| **5 Access Control** (60 + 2FA) | 22 sshd settings (strong ciphers/MACs/KEX detected per OpenSSH version), sudo (`use_pty`, log, timeout), su restriction, pam_faillock, pwquality, pwhistory, `nullok`, yescrypt, login.defs, root and system accounts, TMOUT, umask |
| **6 Logging & Auditing** (34 + 9 extras) | journald, log permissions, auditd with the full CIS rule set (per-CPU syscall filtering, immutable mode), AIDE with audit-tool protection; plus disk-space warnings, log retention sized to the disk and remote logging (see below) |
| **7 System Maintenance** (16) | account database permissions, world-writable/unowned/SUID review, shadowed and empty passwords, duplicates, home directories and dot files |
| **X Extras** (12) | the v1 features beyond CIS: Fail2Ban, unattended upgrades, ClamAV, chkrootkit, Lynis, key-only SSH, root lock, IPv6 off, ping off, extra kernel hardening, unused hardware modules — plus **undoing risky v1.0 settings** |

### SSH forwarding and kernel network settings

- **5.1.8 SSH forwarding** sets `DisableForwarding yes`, as CIS asks, and also switches each kind off by name: `X11Forwarding`, `AllowTcpForwarding`, `AllowAgentForwarding`, `AllowStreamLocalForwarding`, `PermitTunnel` and `GatewayPorts` are all set to `no`. OpenSSH before 10.0 did not turn off X11 and agent forwarding with `DisableForwarding` alone (CVE-2025-32728), and `sshd -T` and security scanners report the single switches. It breaks SSH tunnels, X11 programs and VS Code Remote-SSH; if you need those, set *Block SSH forwarding* to `no` under Change → SSH login.
- **Kernel settings (sysctl)** are written to `/etc/sysctl.d/99-zz-cis-hardening.conf` and set on the running kernel. Three things make them stick:
  - *Interfaces that already exist.* For redirects (sending, accepting, "secure") and IPv6 router advertisements the kernel looks at each interface's own value, so `all` and `default` alone leave an existing interface unchanged. The script also sets every existing interface and writes a `net.ipv4.conf.*.…` line so they are set again at boot. The audit reports an interface that still differs.
  - *UFW.* UFW applies its own `/etc/ufw/sysctl.conf` every time the firewall starts, which switches martian logging back off. Lines there, in `/etc/sysctl.conf` or in a later file in `/etc/sysctl.d` that would set a value back are commented out, and the audit names the file when one does.
  - *Stricter values are kept.* `kernel.yama.ptrace_scope`, `net.ipv4.tcp_syncookies` and `kernel.unprivileged_bpf_disabled` pass at the CIS value or stricter and are never lowered.
- **3.3.11 IPv6 router advertisements** is not pre-selected when this host's IPv6 default route comes from a router advertisement, because switching them off would cut IPv6.

### Disk space, log rotation and remote logging

Logging, auditing, antivirus signatures and package caches all grow under `/var`. A partition that is too small fills up, and with strict auditing a full audit partition stops the system. Section 6 has nine optional extras (marked `+`, not scored) for this:

| Control | What it does |
|---|---|
| **6.4.1 – 6.4.7** Disk space | Review-only warnings for `/`, `/var`, `/var/log`, `/var/log/audit`, `/var/tmp`, `/tmp` and `/boot`: too small, on the small side, or nearly full (space or inodes). The audit report ends with a **DISK SPACE** summary, Mission Control shows **⚠ low disk** in the top bar, and Apply warns before you confirm. |
| **6.4.8** Log retention sized to the disk | Caps the systemd journal by size and age; sets logrotate's schedule, number of copies, compression and a size cap (global options, the syslog files and the sudo log); makes auditd warn at 25 % free space; cleans old package files weekly. |
| **6.4.9** Logs sent to a remote log server | Forwards a copy of every log message with rsyslog over tcp, udp or tls, with a 256 MB disk queue for when the server is down. Switch it on or off in Settings, then apply. |

Minimum / recommended sizes used for the warnings (guidance from this tool, not CIS values): `/` 4 / 8 GB, `/var` 2 / 8 GB, `/var/log` 1 / 4 GB, `/var/log/audit` 1 / 4 GB, `/var/tmp` and `/tmp` 512 MB / 1 GB, `/boot` 256 / 512 MB. A filesystem that holds several of these needs the sum.

**Settings → Log rotation**

- *Automatic* (default) sizes everything to the partition that holds `/var/log`: for example a 600 MB partition gets a 64 MB journal kept 30 days and 4 weekly copies of each log file; 8 GB or more gets up to 2 GB, 90 days and 12 copies.
- *Manual* lets you set the journal size limit, days kept, how often log files rotate (daily, weekly, monthly) and how many copies are kept.
- *Audit logs*: **keep all** is what CIS Level 2 asks, and needs a large partition; **rotate** caps them at a budget you set, which is safer on small disks but makes CIS 6.2.2.1 show as failing.

**Settings → Remote logging** sets on/off, the log server, port and protocol. `tcp` and `udp` are unencrypted; `tls` needs a server certificate for the host name you enter, issued by a CA this machine trusts.

Settings are saved to `/etc/cis-hardening.conf` when you apply and reused on later runs, so a later audit compares the system with what you chose. Command-line options override them for that run.

### Two-factor login (2FA)

Control **5.1.2FA** (listed with the SSH controls, marked `+` because it is an optional extra) adds an authenticator-app code to SSH password logins:

- After you apply it, every user who logs in over SSH is offered the setup: a QR code for an authenticator app and one-time emergency codes. They can skip it, and are asked again at each login until it is done.
- Once a user has set it up, their SSH password login asks for the password and then a 6-digit code.
- Logins with an SSH key are not asked for a code, and commands run without a terminal (`scp`, `rsync`, automation) are never interrupted by the offer.
- It cannot be combined with "SSH key-only logins" (X.7), which switches password logins off.

Select it with <kbd>/</kbd> `2fa` <kbd>Space</kbd> in Mission Control, or `--controls 5.1.2FA` on the command line.

### Backups, Restore and Change

**What is saved, and when**

| What | Where | When |
|---|---|---|
| Snapshot of all of `/etc` plus the list of installed packages, as `cis-hardening-v<version>-<date>-<time>.tar.gz` (readable by root only) | `/root/cis-hardening-backups/` | before every Apply. The newest 9 are kept, plus the very first one (the machine before this script touched it) — 10 at most. |
| A copy of each file a run changes, and the run's log and report | `/var/backups/cis-hardening/run-<id>/` | during every run |
| What each control changed, line by line, so one setting can be undone without touching the others; the run history; the packages added or removed | `/var/lib/cis-hardening/` | after every Apply |
| The profile you used, your settings and your own values | `/etc/cis-hardening.conf` | after every Apply; loaded again on the next start |

The snapshot is a `tar.gz` rather than a zip: `tar` is on every Debian and Ubuntu system, and it keeps owners and permissions, which a zip does not.

When the script finds that it has run before, it loads the profile used last time, shows the last run on the status line (and in the `--audit` header), and adds two buttons next to Apply.

**Restore** (<kbd>r</kbd>)

- *Undo a whole run* — every file that Apply run changed goes back to what it was just before it.
- *Put /etc back from a snapshot* — either only the files this script has changed (recommended), or the whole of `/etc`. The `/etc` of that moment is saved as a new snapshot first.
- *Packages* — packages the script removed can be reinstalled; packages it installed (auditd, AIDE, UFW, Fail2Ban …) can be removed, and the settings that depend on them are undone first. Entries that cannot be changed are greyed out with the reason: a removed package that is no longer in your package sources, or an installed one that is needed to manage the machine (`sudo`, `openssh-server`, `apparmor`).

**Change** (<kbd>c</kbd>)

- *SSH login*, *Password rules*, *Timeouts* — 22 values you can set yourself: login grace time, password attempts, sessions, idle disconnect, root login, forwarding; password length and complexity, lockout, history, expiry; idle shell timeout and sudo password timeout. Each shows the value in force now and what CIS asks for. Apply the change at once, preview it, or keep it for your next Apply.
  A value outside the CIS range is allowed. That check then shows as failing, marked *your own value*, and is not selected again by default — so a later Apply does not quietly put the CIS value back.
- *Undo a setting* — puts one setting (or all of them) back to what it was before this script first changed it: SSH, passwords, 2FA, firewall rules, kernel settings and the rest. Only the lines the script added are taken out, so your own edits to the same file stay. If a file was edited since in a way that conflicts, the undo says so and leaves it alone.

Packages are never changed by undoing a setting or restoring a snapshot; they are handled under Restore → Packages only.

**Removing packages when you apply** — if your selection removes packages, Apply asks first:

- *Keep settings* (default): the package is removed, its configuration and data stay on disk, and a reinstall brings the service back as it was.
- *Remove permanently*: configuration and data are deleted too. The package can still be reinstalled, with default settings.

<p>
<img src="docs/img/change.png" width="49%" />
<img src="docs/img/restore-packages.png" width="49%" />
</p>

What cannot be put back automatically: an AIDE database or audit log that was already written, AppArmor profiles switched to enforce mode, accounts that were locked because they had an empty password, and anything that needs a reboot to leave the running kernel (modules, boot parameters). `--list-changes` shows which settings can be undone fully, partly or not at all.

Every control explains *why* it matters, *what apply changes* and any *risk*. Review-only items (e.g. bootloader password, SUID review) are reported but never changed automatically. Separate partitions can't be created by a script; the audit tells you which are missing.

The score is passing ÷ automatable checks in your profile (Extras excluded). This is a curated implementation of the benchmark guidance, **not a CIS-CAT certification**. Control numbers follow the benchmark's section layout and may differ slightly between benchmark versions.

## Files it manages

Drop-in files wherever the OS supports them, so your own configuration stays untouched:

`/etc/ssh/sshd_config.d/00-cis-hardening.conf` · `/etc/sysctl.d/99-zz-cis-hardening.conf` · `/etc/modprobe.d/cis-hardening.conf` · `/etc/sudoers.d/60-cis-hardening` (validated with `visudo`) · `/etc/default/grub.d/60-cis-hardening.cfg` · `/etc/audit/rules.d/50-cis-*.rules` · `/etc/systemd/journald.conf.d/60-cis-hardening.conf` · `/etc/profile.d/60-cis-*.sh` · `/etc/security/limits.d/60-cis-hardening.conf`

Backups and logs: `/var/backups/cis-hardening/run-<id>/` (`files/`, `manifest`, `run.log`, `report.txt`) · snapshots of `/etc`: `/root/cis-hardening-backups/` · history and change records: `/var/lib/cis-hardening/`.

## Upgrading from v1.0

v1.0 had settings that can break systems. Control **X.1** detects and undoes them, and is pre-selected when found:

- `vfat` blacklisted — breaks the UEFI `/boot/efi` partition
- `squashfs` blacklisted — breaks every snap on Ubuntu
- `nousb` on the kernel command line — disables USB keyboards
- `hidepid=2` on `/proc` without a `gid=` — can break systemd-logind
- `chmod -R 440 /etc/sudoers.d` — makes the directory untraversable

v2 also fixes the v1 bugs where the task names in the run log didn't match the tasks, `auditctl -D | handle_error` always reported an error, the chkrootkit `sed` was malformed, `GRUB_CMDLINE_LINUX` was overwritten, and audit rules were never loaded.

## Partitioning tips

My personal preference is the Debian netinst image with only OpenSSH server. Create separate partitions with these options (CIS 1.1.2):

| Partition | nodev | noexec | nosuid |
|---|:-:|:-:|:-:|
| /tmp, /var/tmp, /dev/shm | ✓ | ✓ | ✓ |
| /var/log, /var/log/audit | ✓ | ✓ | ✓ |
| /home | ✓ | | ✓ |
| /var | ✓ | | ✓ |

## Status, disclaimer and trademarks

- **Status.** v2 is new. Most testing so far has been on Ubuntu 24.04; Debian 12 / 13 and Ubuntu 22.04 / 26.04 have had less. Start with an audit and a dry run, try it on a test machine before a production one, and please [open an issue](https://github.com/vjkolaventy/cis_hardening/issues) if something is off.
- **Independent project.** This script is not affiliated with, sponsored by or endorsed by the Center for Internet Security. "CIS" and "CIS Benchmarks" are trademarks of the Center for Internet Security, Inc.
- **Aligned with, not certified.** Controls follow the published benchmark guidance and its section numbering. A passing score here is not a CIS-CAT assessment and is not evidence of compliance for an audit. The benchmarks themselves are available from [cisecurity.org](https://www.cisecurity.org/cis-benchmarks).
- **No warranty.** The script is provided as is under the [GPL-3.0 licence](LICENSE). You are responsible for what it changes on your systems.

## Feedback and security reports

- Bugs, wrong results and ideas: [issues](https://github.com/vjkolaventy/cis_hardening/issues). Include the distribution, the control ID and the report from `/var/backups/cis-hardening/run-<id>/report.txt` if you have one.
- Security problems: please report them privately as described in [SECURITY.md](SECURITY.md).
- What changed between versions: [CHANGELOG.md](CHANGELOG.md).

## Requirements

Debian 12/13 or Ubuntu 22.04/24.04/26.04 with systemd, Bash 5, `sudo`. Debian does not install `sudo` by default:

```bash
# as root
apt install sudo -y
usermod -aG sudo yourname
```

Inspired by [ovh/debian-cis](https://github.com/ovh/debian-cis) and [captainzero93/security_harden_linux](https://github.com/captainzero93/security_harden_linux). Check your hardening independently with [Lynis](https://github.com/CISOfy/lynis) (`sudo lynis audit system`, installable via control X.6).

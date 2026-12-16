# Security policy

This script runs as root and changes system configuration, so a flaw in it matters. Reports are welcome.

## Supported versions

| Version | Supported |
|---|---|
| v2 (the `main` branch) | yes |
| v1 and earlier | no |

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private reporting instead: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainer sees the report.

Helpful details:

- the distribution and release (for example Debian 13 or Ubuntu 24.04) and the script version shown in its title bar
- the control ID involved (for example `5.1.8`), if you know it
- what you ran, what you expected and what happened
- whether the problem leaves a system less secure than before, locks an administrator out, or can be triggered by an unprivileged user

## What counts

- the script weakening a setting, or reporting a control as passing when it is not
- a change that can lock out administrators or break a system outside the risk already described for that control
- anything an unprivileged local user could use to influence what the script does as root (file handling, temporary files, saved settings)

Hardening advice in general, or a disagreement with a CIS recommendation, is better raised as a normal issue.

## Before you run it

Download the script from this repository only, read what a dry run plans to do, and keep an existing SSH session open until a new login has been tested.

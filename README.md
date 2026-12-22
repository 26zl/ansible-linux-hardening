# Linux hardening

[![CI](https://github.com/26zl/ansible-linux-hardening/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/26zl/ansible-linux-hardening/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)][license]

An Ansible collection that hardens Linux servers, based on the
[CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) and the
[DISA STIGs](https://public.cyber.mil/stigs/).

It has two playbooks:

- `harden` sets up kernel parameters, SSH, accounts, sudo, audit rules, logging, file permissions
  and the crypto policy.
- `audit` scores a server with [Lynis](https://github.com/CISOfy/lynis) and
  [kernel-hardening-checker](https://github.com/a13xp0p0v/kernel-hardening-checker), so you can
  compare before and after.

It doesn't make a server CIS or STIG compliant on its own. [Not covered][not-covered] lists what it
leaves to you.

## Supported distributions

| Distribution | Versions |
| --- | --- |
| Debian | 12, 13 |
| Ubuntu | 22.04, 24.04, 26.04 |
| Raspberry Pi OS, 32-bit and 64-bit | 12, 13 |
| Proxmox VE | 8, 9 |
| Red Hat Enterprise Linux | 9, 10 |
| Rocky Linux | 9, 10 |
| AlmaLinux | 9, 10 |
| CentOS Stream | 9, 10 |
| Oracle Linux | 9, 10 |
| Fedora | 44, 45 |
| Amazon Linux | 2023 |

It stops on older versions and on other distributions. [Proxmox VE][proxmox] and
[Raspberry Pi OS][raspberry] need a few settings of their own.

## Usage

> **Read [Before the first run][before] first.** By default, password logins and root logins over
> SSH are turned off.

You need ansible-core 2.16 or newer. The servers need Python 3, systemd and a user with sudo, and
Fedora also needs `python3-libdnf5`.

```bash
ansible-galaxy collection install git+https://github.com/26zl/ansible-linux-hardening.git

ansible-playbook -i inventory.ini gh_26zl.linux_hardening.audit                    # score before
ansible-playbook -i inventory.ini gh_26zl.linux_hardening.harden --check --diff    # show what would change
ansible-playbook -i inventory.ini gh_26zl.linux_hardening.harden
ansible-playbook -i inventory.ini gh_26zl.linux_hardening.audit                    # score after
```

Both playbooks run on every server in the inventory. Use `--limit` to pick some of them.

Settings go in your inventory, for example in `group_vars/all.yml`:

```yaml
hardening_profile: recommended    # basic, recommended or extreme
hardening_ssh_allow_groups:
  - admins                        # include a group of the user that Ansible logs in as
hardening_firewall_enabled: true
hardening_firewall_allowed_ports:
  - 22/tcp
  - 443/tcp
```

You can also use the role in a playbook of your own:

```yaml
- name: Harden the web servers
  hosts: webservers
  become: true
  roles:
    - role: gh_26zl.linux_hardening.hardening
```

## Profiles

| Profile | For | What it does |
| --- | --- | --- |
| `basic` | Servers whose accounts and crypto settings are managed elsewhere | Kernel parameters, blocked kernel modules, no core dumps, SSH with keys only and no root login, sudo logging, audit rules, file permissions and a login banner |
| `recommended` (default) | Most servers | Also account lockout, password rules, a shell timeout, restricted `su`, private home directories, no SSH forwarding and, on the Red Hat family, post-quantum key exchange |
| `extreme` | Servers with one job and a known list of ports | Also a firewall, daily security updates, file integrity checks with AIDE, locked audit rules and strict SSH algorithms |

Each area can be turned on or off with `hardening_<area>_enabled`, for example
`hardening_auditd_enabled: false`.

## Documentation

- [Before the first run][before]: what changes for the people and services on a server, and the
  checks that stop a run before it locks you out
- [Reference][reference]: every area and the main variables, CIS and STIG, and how to undo a run
- [Contributing][contributing] and [security reports][security]

## License

[MIT][license]

[before]: https://github.com/26zl/ansible-linux-hardening/blob/main/docs/before-the-first-run.md
[contributing]: https://github.com/26zl/ansible-linux-hardening/blob/main/CONTRIBUTING.md
[license]: https://github.com/26zl/ansible-linux-hardening/blob/main/LICENSE
[not-covered]: https://github.com/26zl/ansible-linux-hardening/blob/main/docs/reference.md#not-covered
[proxmox]: https://github.com/26zl/ansible-linux-hardening/blob/main/docs/before-the-first-run.md#proxmox-ve-nodes
[raspberry]: https://github.com/26zl/ansible-linux-hardening/blob/main/docs/before-the-first-run.md#raspberry-pi-os
[reference]: https://github.com/26zl/ansible-linux-hardening/blob/main/docs/reference.md
[security]: https://github.com/26zl/ansible-linux-hardening/blob/main/SECURITY.md

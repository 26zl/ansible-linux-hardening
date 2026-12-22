# Reference

The details behind the [README](../README.md): what each profile and area changes, the
variables, the cryptography, what is left out, how to undo a run, and the audit.

## Profiles

`hardening_profile` sets the defaults of the variables that differ between the three levels. A
variable that you set yourself always wins over the profile. The one exception is the kernel
parameters of the extreme profile, which win over `hardening_sysctl_settings`; change them with
`hardening_sysctl_overrides`.

| | `basic` | `recommended`, the default | `extreme` |
| --- | --- | --- | --- |
| Meant for | Hosts whose accounts and crypto settings are managed elsewhere | Most servers | Servers with one job and a known list of ports |
| SSH | Keys only, no root login, TCP and agent forwarding allowed | Keys only, no root login, no forwarding | Also only post-quantum hybrid and curve25519 key exchange, AEAD ciphers and encrypt-then-MAC MACs, 3 authentication attempts and 30 seconds to log in |
| Accounts and `su` | As the distribution ships them | Lockout after 5 failed logins, no empty passwords, 14-character passwords, umask 027, idle shells close after 15 minutes, `su` restricted | Lockout after 3, 15 characters, umask 077, 10 minutes |
| Home directories | As they are | No group write, no access for others | Same |
| Crypto policy, Red Hat family | As it is | Post-quantum key exchange, no `LEGACY`, no SHA-1 MACs in the SSH server | Also `NO-SHA1` |
| Kernel | Hardened parameters, blocked modules | Same | Also no io_uring where the kernel can switch it off, and only root may trace processes |
| Audit rules | Loaded | Loaded | Locked until the next reboot |
| Firewall | Off | Off | On |
| Security updates | As they are | As they are | Installed every day |
| File integrity checking with AIDE | Off | Off | Every day |

The other areas are the same in every profile. FIPS mode is in none of them; see
[Cryptography](#cryptography).

## What the role changes

Each area has a variable `hardening_<area>_enabled` and a tag of the same name, so
`--tags ssh,sysctl` or `--skip-tags auditd` select areas for one run.

| Area | What it does | Files |
| --- | --- | --- |
| `packages` | Removes telnet, rsh, NIS and talk clients and servers and prelink | |
| `sysctl` | Sets and applies kernel parameters: no ICMP redirects, source routing or packet forwarding, reverse path filter, SYN cookies, martian logging, ASLR, restricted kernel pointers, kernel log, ptrace and BPF, protected links and FIFOs; in the extreme profile also no io_uring and ptrace for root only | `/etc/sysctl.d/zz-hardening.conf` |
| `modules` | Blocks unused file system, network protocol, Bluetooth and storage modules | `/etc/modprobe.d/hardening.conf` |
| `coredump` | Disables core dumps, and apport on Ubuntu | `/etc/security/limits.d/hardening.conf`, `/etc/systemd/coredump.conf.d/hardening.conf`, `/etc/default/apport` |
| `ctrl_alt_del` | Disables the reboot on Ctrl-Alt-Del | `/etc/systemd/system/ctrl-alt-del.target`, `/etc/systemd/system.conf.d/hardening.conf` |
| `auth` | Password ageing and umask for new accounts, password quality, lockout after failed logins, no empty passwords, shell timeout, restricted `su` | `/etc/login.defs`, `/etc/default/useradd`, `/etc/profile.d/hardening.sh`, `/etc/security/pwquality.conf`, `/etc/security/faillock.conf`, `/etc/pam.d/su`, the PAM stack, on the Debian family `/usr/share/pam-configs/unix`, `faillock` and `faillock_notify` in the same directory; the group `sugroup` |
| `sudo` | Runs sudo commands in a pseudo terminal and logs them to a file that is rotated | `/etc/sudoers.d/hardening`, `/etc/logrotate.d/hardening-sudo` |
| `banner` | Writes the login banner | `/etc/issue`, `/etc/issue.net` |
| `crypto` | Red Hat family: replaces the `LEGACY` crypto policy with `DEFAULT`, adds the modules of `hardening_crypto_policy_modules` that the release ships, and a module that removes CBC ciphers and SHA-1 MACs from the SSH server | `/etc/crypto-policies/policies/modules/HARDENING-SSH.pmod`, the policy set with `update-crypto-policies` |
| `fips` | In no profile. Enables FIPS mode for the next boot on RHEL 9, its rebuilds and Amazon Linux 2023 | the crypto policy, the kernel command line, the initramfs |
| `ssh` | Keys only, no root login, no forwarding of ports, sockets, agents or X11, session and login limits, verbose logging, banner, no CBC, SHA-1 or MD5 algorithms, on the Red Hat family through the `crypto` area; in the extreme profile only post-quantum hybrid and curve25519 key exchange, AEAD ciphers and encrypt-then-MAC MACs | `/etc/ssh/sshd_config.d/00-hardening.conf`, an `Include` line at the top of `/etc/ssh/sshd_config` |
| `auditd` | Installs auditd and rules for time, accounts, network settings, access control policy, logins, permission changes, denied file access, mounts, deletions, sudo and kernel modules, and loads them again when the kernel lacks some | `/etc/audit/rules.d/hardening.rules` |
| `journald` | Keeps the journal on disk and compressed, and stops when a drop-in that journald reads later sets another storage mode | `/etc/systemd/journald.conf.d/hardening.conf` |
| `permissions` | Restricts the account databases, the cron files and the home directories | |
| `firewall` | Extreme profile. Blocks incoming connections except the listed ports and, with firewalld, the services of its default zone; ufw on the Debian family, firewalld on the Red Hat family. Adds ports but never removes one, and never reloads firewalld | `/etc/default/ufw`, `/etc/ufw/sysctl.conf`, the firewalld configuration |
| `updates` | Extreme profile. Installs security updates every day with unattended-upgrades or dnf-automatic, and never reboots the host | `/etc/apt/apt.conf.d/20auto-upgrades`, on Raspberry Pi OS `/etc/apt/apt.conf.d/51hardening-raspberry-pi`, `/etc/dnf/automatic.conf` or on Fedora `/etc/dnf/dnf5-plugins/automatic.conf` |
| `aide` | Extreme profile. Installs AIDE, records the files as the role leaves them and checks them every day | `/var/lib/aide/`, on Amazon Linux 2023 `/etc/systemd/system/aide-check.service` and `.timer` |

A run that fails halfway leaves the areas before the failure fully applied, because the services
of an area are reloaded as soon as its files are written.

### Differences between distributions

The Debian family gets the lockout after failed logins from two `pam-auth-update` profiles, and
the Red Hat family from the `with-faillock` feature of authselect. Where authselect has no profile
yet, as on the version 9 cloud images, and the PAM files are still the ones the distribution
shipped, the role selects one with `--force`: `sssd` if the SSSD client is installed, as a regular
installation has it, otherwise `local` or `minimal`. PAM files that were edited by hand are never
replaced; the run fails and says what to do.

Empty passwords are refused through the `without-nullok` feature of authselect on the Red Hat
family. The Debian family has no such switch, so the role removes `nullok` from the `unix` profile
of pam-auth-update, and an update of `libpam-runtime` puts it back until the role runs again.

The Debian family gets the SSH algorithms in the SSH server configuration. The Red Hat family takes
them from its system-wide crypto policy, so there the `crypto` area sets them through the policy
module `HARDENING-SSH`, which applies to the SSH server only.

sudo-rs, the default sudo of Ubuntu 26.04, logs to syslog only, so no sudo log file is configured
there. shadow-utils 4.20 and later, which Fedora 45 ships, ignore the minimum password age. apport,
the crash reporter of Ubuntu, takes core dumps through a pipe that no limit stops and sets
`fs.suid_dumpable` back to 2 at every boot, so the role turns it off and masks `apport.service`.

The role adds ports to firewalld's default zone. Before applying changes it checks the runtime
and permanent firewalld bindings, NetworkManager profiles and legacy `ifcfg` files for assignments
to other zones. If NetworkManager is enabled, it must be running for the role to check its
profiles. For hosts with bindings to other zones, manage firewalld separately and set
`hardening_firewall_enabled: false`. A running firewalld gets ports at runtime and in its permanent
configuration without a reload, which preserves rules that other tools added at runtime.

The Debian family installs AIDE without its recommended packages, which would pull in a mail
server, so its daily report goes to `/var/log/aide/` instead of root's mailbox. Ubuntu 22.04 runs
the daily check from cron, and Amazon Linux 2023, which ships no timer, gets the one that Fedora
and RHEL ship.

Raspberry Pi OS counts as Debian. A kernel parameter that the running kernel lacks, such as
`kernel.yama.ptrace_scope` on the kernel of Raspberry Pi OS, is left out of the file and named in
the output; a container keeps every parameter, because it sees those of its host. A module that
the kernel has built in, such as `usb-storage` there, cannot be blocked, and the role names it.
unattended-upgrades also gets the archives of Raspberry Pi OS; see
[Raspberry Pi OS](before-the-first-run.md#raspberry-pi-os).

The audit rules cover the 32-bit system calls next to the 64-bit ones on x86_64 and on a 64-bit Arm
kernel under a 32-bit userland. Under a 64-bit Arm userland they cover the 64-bit system calls only,
although many such kernels also run 32-bit programs. The 32-bit rules of x86 and Arm also name
`chown32`, `lchown32`, `fchown32`, `truncate64` and `ftruncate64`, which 32-bit programs use instead
of the older calls. The 64-bit system calls of Arm, LoongArch and RISC-V lack the oldest file calls,
such as `open` and `chmod`, so the rules there name only their successors, such as `openat` and
`fchmodat`.

## Variables

The table lists the variables that are used most. Every variable is described in
[`roles/hardening/meta/argument_specs.yml`](../roles/hardening/meta/argument_specs.yml), which
`ansible-doc -t role gh_26zl.linux_hardening.hardening` prints, and has its default in
[`roles/hardening/defaults/main.yml`](../roles/hardening/defaults/main.yml). Where a default depends
on the profile, the table gives the recommended one and the others in brackets.

| Variable | Default | Purpose |
| --- | --- | --- |
| `hardening_profile` | `recommended` | `basic`, `recommended` or `extreme`; see [Profiles](#profiles) |
| `hardening_<area>_enabled` | `true`, but `false` for firewall, updates, aide and fips (extreme: `true` except fips; basic: `false` for auth and crypto) | Switch an area on or off |
| `hardening_safety_checks` | `true` | Stop before a change that would cut off the run |
| `hardening_ssh_permit_root_login` | `"no"` | `PermitRootLogin`; quote the value |
| `hardening_ssh_password_authentication` | `false` | Allow password logins over SSH |
| `hardening_ssh_allow_users`, `hardening_ssh_allow_groups` | `[]` | Limit who may log in over SSH |
| `hardening_ssh_allow_tcp_forwarding` | `false` (basic: `true`) | Allow tunnels and jump host use |
| `hardening_ssh_strict_algorithms` | `false` (extreme: `true`) | Only post-quantum hybrid and curve25519 key exchange, AEAD ciphers and encrypt-then-MAC MACs |
| `hardening_ssh_match_overrides_allowed` | `false` | Keep `Match` blocks that loosen the SSH settings for some users, groups or addresses |
| `hardening_crypto_policy_modules` | `["PQ"]` (extreme: `["PQ", "NO-SHA1"]`) | Crypto policy modules to add on the Red Hat family |
| `hardening_ip_forwarding` | `false` | Leave packet forwarding as the host has it |
| `hardening_sysctl_overrides` | `{}` | Change or add single kernel parameters; one set to `null` is left out |
| `hardening_modules_disabled` | 23 modules | Kernel modules to block |
| `hardening_password_min_length` | `14` (extreme: `15`) | Minimum password length |
| `hardening_faillock_deny`, `hardening_faillock_unlock_time` | `5` (extreme: `3`), `900` | Lockout after failed logins |
| `hardening_umask`, `hardening_shell_timeout` | `"027"`, `900` (extreme: `"077"`, `600`) | Login shell defaults |
| `hardening_su_restrict`, `hardening_su_group` | `true`, `sugroup` | Who may use `su` |
| `hardening_banner_text` | a short legal notice | Text of the login banner |
| `hardening_auditd_immutable` | `false` (extreme: `true`) | Lock the audit rules until the next reboot |
| `hardening_firewall_allowed_ports` | `["22/tcp"]` | Ports that stay reachable |
| `hardening_firewall_ignored_ports` | `[]` | Ports of listening services that the firewall may block, such as `123/udp` of an NTP client |
| `hardening_updates_security_only` | `true` | Let dnf-automatic install security fixes only |

## Cryptography

Someone who records SSH sessions today could decrypt them once a large quantum computer exists.
The hybrid key exchanges `mlkem768x25519-sha256` and `sntrup761x25519-sha512` combine a
post-quantum algorithm with X25519, so a session stays safe as long as either of them holds. After
a run, every supported distribution offers one of them. Debian 12 and the Ubuntu releases up to
24.04 offer sntrup761 and the newer ones ML-KEM, and RHEL 9 and Amazon Linux 2023 get ML-KEM from
the `PQ` module of the crypto policy. The client chooses, so this protects sessions from clients
with OpenSSH 9.0 or newer, and 9.9 or newer for ML-KEM.

Signatures and keys stay as they are. OpenSSH has no post-quantum signatures yet, and forging a
login needs a quantum computer at the time of the login, not years later. Ed25519 keys and RSA
keys of 3072 bits or more are fine.

FIPS mode is about compliance, not strength. It limits the host to FIPS-validated algorithms,
which on RHEL 9 removes Ed25519, X25519, ChaCha20-Poly1305 and the post-quantum key exchange, so
SSH then accepts only RSA and ECDSA keys. Set `hardening_fips_enabled: true` when a contract or
regulation asks for it. The role then runs `fips-mode-setup --enable` on RHEL 9, its rebuilds and
Amazon Linux 2023 and leaves the reboot to you. It stops first when the login user has no RSA or
ECDSA key, which is one of the [safety checks](before-the-first-run.md#safety-checks).

When FIPS mode is enabled, the crypto policy changes at once, and sshd takes it up at its next
reload, which can come in the same run. Log in with the RSA or ECDSA key before the run, because
the check reads the keys of the login user, not the key that the run uses. After the reboot, sshd
offers only its ECDSA and RSA host keys, so clients that know only its Ed25519 key have to accept a
new one. RHEL 10 and Fedora enable FIPS mode during the installation, and Ubuntu through Ubuntu
Pro, so the role refuses there. A host in FIPS mode keeps the SSH algorithms of the FIPS policy,
which include AES-CTR and HMAC-SHA1, because the `crypto` area leaves such a host alone;
`hardening_ssh_strict_algorithms` has no effect there.

## CIS and STIG

The areas follow these sections of the CIS Benchmarks for the supported distributions and the
matching requirements of the RHEL and Ubuntu STIGs. The kernel parameters also follow the
[Kernel Self Protection Project](https://kspp.github.io/Recommended_Settings) recommendations.
Rule numbers differ between benchmark versions, so the table names the topics.

| Area | CIS Benchmark topic | STIG topic |
| --- | --- | --- |
| `packages` | Legacy services and service clients | Prohibited packages such as telnet and rsh |
| `sysctl` | Network kernel parameters, additional process hardening | Kernel and network stack parameters |
| `modules` | File system and network kernel modules, USB storage | Disabled kernel modules |
| `coredump` | Core dump restrictions | Core dump restrictions |
| `ctrl_alt_del` | | Ctrl-Alt-Del and its burst action |
| `auth` | PAM password quality, lockout and `nullok`, shadow password parameters, default umask, shell timeout, access to `su` | Password complexity and lifetime, account lockout, blank passwords, session timeout |
| `sudo` | sudo pseudo terminal and log file | |
| `banner` | Command line warning banners | Standard notice and consent banner |
| `crypto` | System-wide crypto policy | Approved cryptography for SSH and the system |
| `fips` | | FIPS 140 validated cryptography |
| `ssh` | SSH server configuration | SSH server configuration |
| `auditd` | Audit rules | Audit record generation |
| `journald` | journald configuration | |
| `permissions` | System file permissions, cron permissions, home directories | File permissions of account databases and home directories |
| `firewall` | Host based firewall | Deny-by-default firewall |
| `updates` | Software updates | Security patches |
| `aide` | Filesystem integrity checking | File integrity tool |

## Not covered

Partitions and mount options, such as a separate `/tmp` with `noexec`, are left alone because they
need a change to the disk layout. So are the boot loader password and permissions and hardening
options on the kernel command line: a mistake there leaves the host unbootable, and Debian's
`update-grub` resets the permissions. Only the `fips` area adds `fips=1`. SELinux and AppArmor
stay in the mode the distribution ships. Time synchronisation, remote logging and malware scanners
depend on the infrastructure around the host.

Password expiry of existing accounts is not changed, because it could lock service accounts out.
There are no audit rules for each privileged command, since they need a file system scan on every
host. Audit log retention and the action on a full disk, such as `max_log_file_action = keep_logs`
and `admin_space_left_action = single`, are not set either. Keeping every log fills the disk, and
the action then takes the host down to single-user mode, so these settings need a separate
`/var/log/audit` and monitoring. `KbdInteractiveAuthentication` is left as it is: it is off in
every supported distribution, and hosts with one-time passwords need it.

Stricter kernel parameters, such as `kernel.modules_disabled`, `kernel.kexec_load_disabled`,
`user.max_user_namespaces`, `net.ipv6.conf.*.accept_ra` and `kernel.yama.ptrace_scope` 3, break
kdump, rootless containers, IPv6 autoconfiguration or debugging. Add them with
`hardening_sysctl_overrides` where they fit. Lynis suggests stricter SSH limits than CIS asks for;
the extreme profile tightens some, and `hardening_ssh_max_auth_tries` and the related variables set
more. OpenSSH has no post-quantum signatures for SSH keys yet (see [Cryptography](#cryptography)).
Reboots after updates are left to you, because a reboot is a decision about the service;
`needs-restarting -r` and `/var/run/reboot-required` show when one is due.

The role does not enable FIPS mode on RHEL 10, Fedora and Ubuntu, where that happens during the
installation or through Ubuntu Pro, nor on Debian, which has no FIPS mode. RHEL 8, SUSE, Alpine and
Arch are not supported.

## Undo

There is no undo playbook. To take a setting back, switch its area off and undo its changes by
hand.

Delete the files of the area that are named `hardening`, as listed under
[What the role changes](#what-the-role-changes), and restart the service they belong to. Revert
the edited lines in `/etc/login.defs`, `/etc/default/useradd`, `/etc/security/pwquality.conf`,
`/etc/security/faillock.conf`, `/etc/pam.d/su`, `/etc/default/apport` and `/etc/default/ufw`, and
the block at the end of `/etc/ufw/sysctl.conf`. Remove the line
`Include /etc/ssh/sshd_config.d/*.conf` from the top of `/etc/ssh/sshd_config` if the distribution
did not have it there. Unmask what the role masked with
`systemctl unmask ctrl-alt-del.target apport.service`, and restore `/etc/issue`, `/etc/issue.net`,
the file modes and the removed packages from the distribution.

If the SSH checks stop a run after it edits files, the SSH server keeps running with its earlier
configuration, and the role notes the pending reload in `/run/hardening-sshd-reload-pending`. The
next run that passes the checks reloads the server, also when it changes no file itself. Restore
or correct the files from the console and run `sshd -t` before reloading or rebooting. Verify a new SSH connection from the controller
and each required management path.

On the Debian family, remove the lockout with `pam-auth-update --remove faillock faillock_notify`
and then delete `/usr/share/pam-configs/faillock` and `faillock_notify`. On the Red Hat family, use
`authselect disable-feature with-faillock`; authselect keeps a backup of the files it replaced in
`/var/lib/authselect/backups`. Empty passwords are allowed again with
`authselect disable-feature without-nullok` on the Red Hat family, and on the Debian family with
`apt-get install --reinstall libpam-runtime` and `pam-auth-update --package`. `groupdel sugroup`
deletes the group.

Set the crypto policy back to the one the host had before, often `DEFAULT`, with
`update-crypto-policies --set <policy>`, and delete
`/etc/crypto-policies/policies/modules/HARDENING-SSH.pmod`. The role adds modules to the policy but
never removes them. `fips-mode-setup --disable` and a reboot leave FIPS mode.

Stop the automatic updates with `systemctl disable --now dnf-automatic.timer`, on Fedora
`dnf5-automatic.timer`, or with `APT::Periodic::Unattended-Upgrade "0";` in
`/etc/apt/apt.conf.d/20auto-upgrades`; on Raspberry Pi OS, delete
`/etc/apt/apt.conf.d/51hardening-raspberry-pi` to leave its archives out again. The role also set
`apply_updates = yes` in the configuration of dnf-automatic and on Fedora created
`/etc/dnf/dnf5-plugins/automatic.conf`, so a timer that is enabled again installs updates. Remove
AIDE with its package and `/var/lib/aide`; on Amazon Linux 2023 also run
`systemctl disable --now aide-check.timer` and delete `/etc/systemd/system/aide-check.service` and
`aide-check.timer`. Turn the firewall off with `ufw disable` or `systemctl disable --now firewalld`.
The ports that the role opened stay listed until you remove them with `ufw delete allow <port>` or
`firewall-cmd --permanent --remove-port=<port>`.

Kernel parameters and locked audit rules keep their values until the next reboot. Switching from
the extreme profile to a lower one leaves the firewall, the automatic updates and AIDE in place;
undo them as described here.

## Audit

`playbooks/audit.yml` downloads Lynis 3.1.7 and kernel-hardening-checker 0.6.17.1 to a temporary
directory on each host, checks their SHA-256 checksums, runs them as root and removes the
directory again. It prints the Lynis hardening index, the Lynis warnings and suggestions, and the
kernel parameters that kernel-hardening-checker would set differently. Lynis also writes
`/var/log/lynis.log` and `/var/log/lynis-report.dat`, and the playbook installs `tar` where it is
missing. The full Lynis report stays on the host. Warnings and suggestions can include host
details, so treat the Ansible output and the files under `/var/log` as internal audit records.

The hosts need access to github.com, or `audit_lynis_url` and `audit_kernel_checker_url` pointing
at a mirror. kernel-hardening-checker needs Python 3.9 or newer, and
`audit_kernel_checker_enabled: false` skips it.

Both tools are licensed under the GPL 3.0 and are downloaded from their projects at run time; the
collection does not include them. Both ask for more than this role sets, as described under
[Not covered](#not-covered).

## Running from a checkout

Without installing the collection, the same playbooks run from a clone of the repository:

```bash
git clone https://github.com/26zl/ansible-linux-hardening.git
cd ansible-linux-hardening
ansible-playbook -i inventory.ini playbooks/harden.yml --check --diff
```

The repository's `ansible.cfg` only sets the role path, but while you run from the checkout it
replaces your `~/.ansible.cfg`, so copy settings such as the remote user into it. With
[ansible-navigator](https://docs.ansible.com/projects/navigator/) the playbooks run inside an
execution environment:

```bash
ansible-navigator run playbooks/harden.yml -i inventory.ini --mode stdout
```

To choose hosts, use `--limit`, or `-e hardening_hosts=<pattern>` (`audit_hosts` for the audit).
These two work only as extra variables and are ignored in the inventory.

## Ansible Automation Platform

Create a project from this repository, then a job template that runs `playbooks/harden.yml` or
`playbooks/audit.yml` with privilege escalation enabled. The inventory and the limit of the job
template choose the hosts, or the extra variable `hardening_hosts` or `audit_hosts` does. The job
type "Check" runs the playbook in check mode.

Set the variables as extra variables or through a survey, where `hardening_profile` fits a
multiple-choice question. Survey answers arrive as text, which the role accepts for the yes/no and
number variables. List variables need extra variables or a multiple-select question. The variables
configure the hosts as root, so leave free-text questions to people who may change the hosts
anyway.

Any execution environment with ansible-core 2.16 or newer works, because the collection needs no
other collections. AAP 2.5, 2.6 and 2.7 use 2.16 by default.

## ansible-core versions

The collection needs ansible-core 2.16 or newer. For production, use a version that still receives
security fixes; the
[ansible-core support matrix](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html#ansible-core-support-matrix)
lists them and the Python versions they need on the hosts.

The late 2.16 releases warn that "Using a mapping for `action` is deprecated"; that warning comes
from their own check of the role arguments, not from this collection. The download module of 2.16
does not run on Python 3.15, so with 2.16 the audit playbook fails on Fedora 45, while the
hardening role works there.

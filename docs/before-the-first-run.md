# Before the first run

The role refuses to start when the run would cut itself off (see [Safety checks](#safety-checks)),
but it cannot know who else uses the host, and it makes no backups. Take a snapshot of an
important host first.

## Production pilot

1. Install a fixed version, and save the inventory, variables and audit output used for the pilot.
   Each [release](https://github.com/26zl/ansible-linux-hardening/releases) has the collection as a
   tarball, with its SHA-256 in `SHA256SUMS`:
   `ansible-galaxy collection install ./gh_26zl-linux_hardening-X.Y.Z.tar.gz`. Choose one host with
   the same distribution, authentication setup and network path as the intended rollout.
2. Confirm out-of-band console access. Take a snapshot or an application-consistent backup that
   covers the host, and rehearse restoring it on a disposable copy. Check that the restored host
   boots and that you can log in and reach its services.
3. Run the `harden` playbook with `--check --diff` and `--limit` for the pilot host. Review SSH
   users and groups, sudo, PAM, listening ports and firewall rules with the owners of the
   affected services. On Debian and Ubuntu this can refresh the APT package index.
4. Keep console access available while you apply. Open a fresh SSH connection from each required
   management path, check sudo and service traffic from clients, and check the audit and journal
   state. Reboot and repeat these checks to confirm the settings survive boot.
5. If a check fails, stop the rollout and use the console and your tested recovery procedure.
   Keep the backup until the pilot passes. See [Undo](reference.md#undo) for individual settings.

## Recommended and basic profiles

These are the changes that people and services on the host notice with the recommended profile,
the default. The basic profile leaves out the changes to accounts, `su`, home directories and the
crypto policy, and allows SSH forwarding.

SSH accepts public keys only, and root can no longer log in, so every person and every service
that logs in needs a key and an account of their own. Forwarding over SSH is off, so jump hosts,
port forwards and editors that work over SSH tunnels need
`hardening_ssh_allow_tcp_forwarding: true`. Kerberos logins over SSH (GSSAPI) are off in every
profile, and hosts in FreeIPA or Active Directory whose users log in with Kerberos tickets need
`hardening_ssh_gssapi_authentication: true`. SSH allows four authentication attempts, which an
agent that offers many keys runs out of; use `IdentitiesOnly yes` on the client. SSH reads the
role's drop-in at the `Include` in `sshd_config`. Settings above that line can take precedence
and cause the role to stop before reloading. Set the role variables to keep any stricter settings
you need, such as a lower `MaxAuthTries`.

Packet forwarding is turned off, so routers, VPN gateways and container or Kubernetes hosts need
`hardening_ip_forwarding: true`, which leaves forwarding for IPv4 and IPv6 as the host has it. The
role will not turn the firewall on for such a host, so set it up yourself first, with rules for the
forwarded traffic. Reverse path filtering is set to strict for `all` and `default`, the values that
CIS checks. The kernel uses the higher of that and the value of each interface, which systemd sets
as the interface appears: 2, loose, on Debian and Ubuntu, whose interfaces therefore stay loose,
and 1 on RHEL and its rebuilds. A host with asymmetric routing needs
`net.ipv4.conf.all.rp_filter: 2` in `hardening_sysctl_overrides`. A parameter set to `null` there
is left out, so the kernel keeps its own value, such as `kernel.sysrq` on a host whose SysRq keys
are the way out of a hang.

`su` is limited to root and the group `sugroup`, which the role creates empty; sudo is not
affected by that. Five failed logins, sudo password prompts included, lock an account for 15
minutes, but root is never locked. An account with an empty password can no longer log in or use
sudo, because `pam_unix` loses its `nullok` option. New passwords need 14 characters from four
character classes and expire after 365 days, while existing accounts keep their expiry dates. sudo
is installed where it is missing, so that the commands run through it are logged; on a host that
only root logs in to, such as a container, `hardening_sudo_enabled: false` leaves it out.

The umask becomes 027 for every session that PAM opens, because `pam_umask` reads it from
`/etc/login.defs`: SSH logins and remote commands, cron jobs, and sudo, through which Ansible's
`become` runs. `pam_umask` gives a user whose primary group has the user's own name 007, and login
shells set 027 again. Files that root, a cron job or a task of another Ansible role creates without
a mode are then unreadable for other users, so give such tasks a mode. A container that reads a
bind-mounted file as a user of its own is one of those other users. Login shells close after 15
idle minutes, inside tmux or screen too; set `hardening_shell_timeout: 0` on a host where people
keep sessions open. Home directories lose group write and all access for others, so a web server
that serves files from a home directory can no longer read them; see
`hardening_home_permissions_enabled`.

USB storage, FireWire, Bluetooth and a list of rarely used file systems and network protocols,
among them SCTP and CAN, can no longer be loaded; see `hardening_modules_disabled`. A disk on USB
needs `usb-storage`, so the role stops before it blocks a module that is loaded. A module that the
kernel has built in, as Raspberry Pi OS has `usb-storage`, cannot be blocked, and the role names it.
To read a USB disk once on a host where the module is blocked,
`modprobe -i usb-storage` loads it anyway: `-i` skips the `install` line, no file changes, and the
next boot blocks the module again. Core dumps are off, and unprivileged users can no longer read
the kernel log, attach a debugger to a running process of their own or use BPF. `/etc/issue` and
`/etc/issue.net` are replaced by the banner text.

On the Red Hat family the crypto policy changes. `LEGACY` becomes `DEFAULT`, and RHEL 9 and Amazon
Linux 2023 get post-quantum key exchange for SSH and TLS. Middleboxes that cannot handle the larger
first TLS message break such connections. To leave the post-quantum module out of the first run,
set `hardening_crypto_policy_modules: []`. A host that has it already keeps it, because the role
never removes a module, so set the policy again without it, for example with
`update-crypto-policies --set DEFAULT:HARDENING-SSH`. [Cryptography](reference.md#cryptography)
has the background.

The firewall stays off. Turn it on with `hardening_firewall_enabled: true` once
`hardening_firewall_allowed_ports` lists every service of the host, since everything else is then
dropped.

## Extreme profile

The extreme profile goes further. It turns on a firewall that blocks incoming connections except
`hardening_firewall_allowed_ports` and, on the Red Hat family, the services of the default zone of
firewalld. Those are usually ssh and dhcpv6-client, plus cockpit on RHEL and its rebuilds and mDNS
on Fedora and Amazon Linux. Before it enables the firewall, the role stops when a service of the
host listens on a port that neither the list, `hardening_firewall_ignored_ports` nor that zone
holds, and when the host forwards packets. It never removes a port, so take ports that leave the
list out yourself, as described under [Undo](reference.md#undo). Where firewalld runs already, the
role adds the ports to the running firewall and to its permanent configuration without a reload,
so rules that other tools added at runtime stay. It stops when the default zone of firewalld
accepts every connection, as the `trusted` zone does, because the firewall would then block
nothing.

It also locks the audit rules until the next reboot, so changing them needs a reboot too. Login
shells get the umask 077 and a 10-minute timeout, and files that root creates by hand, web content
included, are then readable for root only. io_uring is switched off and only root may trace
processes, so software that needs io_uring fails, and `strace` and `gdb` need root. The io_uring
switch came with Linux 6.6 and RHEL 9 has it too; older kernels, such as the one of Debian 12, keep
io_uring.

SSH then allows only modern algorithms and three authentication attempts. Clients need curve25519
and ChaCha20-Poly1305 or AES-GCM, which OpenSSH has had since 6.5 and PuTTY since 0.68. On the Red
Hat family the crypto policy also gets `NO-SHA1`, so a repository whose packages are signed with
SHA-1 stops working. Leaving the extreme profile does not take that module out again; set the
policy without it with `update-crypto-policies --set`.

Security updates are installed every day, without reboots. CentOS Stream publishes no security
advisories and gets all updates, and Raspberry Pi OS gets all updates of its own archives, which
have no security suite either. Amazon Linux 2023 finds updates only once its release version is
unlocked, which the role leaves to you. AIDE checks the files every day against a database of the
hardened host. After an intended change, renew the database with `aideinit --yes --force` on the
Debian family, or on the Red Hat family with `aide --update` and by moving
`/var/lib/aide/aide.db.new.gz` to `aide.db.gz`.

## Proxmox VE nodes

The nodes of a Proxmox VE cluster log in to each other as root with keys, and a live migration
carries the guest through a socket that SSH forwards. A node of a cluster therefore needs
`hardening_ssh_permit_root_login: prohibit-password` and `hardening_ssh_allow_tcp_forwarding: true`,
and the role stops without them. The firewall of the extreme profile would also filter the bridged
traffic of the guests, so the role stops before it enables a firewall there; use the Proxmox VE
firewall instead. A node with disks on USB keeps `usb-storage` out of `hardening_modules_disabled`.
Proxmox VE writes its own `/etc/issue` at every boot, so the role masks `pvebanner.service` to keep
the banner, and `proxmox-backup-banner.service` on Proxmox Backup Server for the same reason. Its web interface runs as `www-data` and reads the task list, which `qm`, `pct` and the
other tools of root write with mode 0644 less the umask, so a node keeps `hardening_umask: "022"`;
the role stops before a umask that would hide the list from others.

Proxmox VE sets `net.ipv4.conf.all.rp_filter` to 2 in `/usr/lib/sysctl.d/pve-firewall.conf`, and
the role's file, which is read after it, sets 1. The kernel applies the higher of the value for
`all` and that of the interface, and Debian gives every interface 2, so the check stays loose
either way; to keep the value that Proxmox VE ships, set both `rp_filter` keys to `null` in
`hardening_sysctl_overrides`. With `log_martians`, a node logs the broadcasts that the firewall
bridge of a guest (`fwbr…`) passes up to it. The bridge has no address, so the reverse path check
drops these packets as it always did, now with a line in the kernel log: typically a few dozen an
hour for each such bridge. Bluetooth is often loaded on a node, and nothing there uses it;
unload it with `modprobe -r btusb bluetooth` before the run, or the role stops before it blocks a
loaded module.

## Raspberry Pi OS

The role treats Raspberry Pi OS as the Debian release it is built on, the 32-bit system included.
Its kernel and settings differ from Debian's:

- The kernel has no Yama, so `kernel.yama.ptrace_scope` does not exist and users can still trace
  their own processes. The role leaves each kernel parameter that the running kernel lacks out of
  `/etc/sysctl.d/zz-hardening.conf` and names it in its output.
- `usb-storage` is built into the kernel, so USB storage stays usable, a root disk on USB too, and
  the role names the module in its output. The onboard Bluetooth loads `bluetooth` while it is in
  use, and the role stops before it blocks a loaded module: take `bluetooth` and `btusb` out of
  `hardening_modules_disabled`, or turn Bluetooth off first with `dtoverlay=disable-bt` in
  `/boot/firmware/config.txt` and a reboot.
- The journal is kept in memory, by `40-rpi-volatile-storage.conf` in
  `/usr/lib/systemd/journald.conf.d`, to spare the SD card. The role's drop-in is read after that
  file and keeps the journal on disk, which writes to the card all the time. Keep the journal in
  memory with `hardening_journald_enabled: false`, or use a card made for constant writes or a disk
  on USB.
- AppArmor is built into the kernel but not enabled, and the role leaves the kernel command line in
  `/boot/firmware/cmdline.txt` alone.

The configuration of unattended-upgrades names only Debian's archives, so it would leave out the
kernel and the firmware, which come from the Raspberry Pi archive, and on the 32-bit system every
package, which comes from the Raspbian archive. In the extreme profile the role adds the archives
that apt uses to `/etc/apt/apt.conf.d/51hardening-raspberry-pi`.

On a 64-bit kernel under the 32-bit system, as on a Pi 5, the audit rules cover the 32-bit system
calls of its programs and the 64-bit ones that a 64-bit program could make.

## Safety checks

With `hardening_safety_checks: true`, the default, the role looks at the host before its first
change and stops when the run would cut itself off or break what the host is used for.

For SSH, it stops when the run logs in as root and root logins are about to be closed to it, which
includes `prohibit-password` for a run that logs in with a password. It stops when the run logs in
with a password from the inventory and password logins are about to be disabled; a password given
with `--ask-pass` is not visible to the role. It also stops when password logins are about to be
disabled and the login user has no `~/.ssh/authorized_keys`. Keys from an `AuthorizedKeysCommand`,
from certificates or from another `AuthorizedKeysFile` count as well. An
allow list in `hardening_ssh_allow_users` or `hardening_ssh_allow_groups` must include the login
user of the run, though the host part of a `user@host` pattern is not checked. The role also
refuses an `/etc/ssh/sshd_config` that includes the drop-ins below a `Match` block, where sshd
would reject them. On a node of a Proxmox VE cluster it stops when root logins with keys, SSH
forwarding or the allow lists would shut out the other nodes. On the Red Hat family it runs
`sshd -t` before it sets the crypto policy, because that restarts the SSH server, which then exits
on a configuration that it rejects.

Before it enables the firewall, the role makes sure that the port list holds the SSH port of the
run. Every TCP or UDP port that a service listens on must also be in
`hardening_firewall_allowed_ports` or `hardening_firewall_ignored_ports`, or be open in the default
zone of firewalld. Loopback addresses, DHCP clients, the ephemeral UDP socket of
`systemd-timesyncd`, mDNS, LLMNR and rpcbind without an NFS server do not count. Where firewalld is
not installed yet, the check counts the services that the default zone of its package opens:
ssh and dhcpv6-client, and cockpit except on Fedora and Amazon Linux.
The role also stops before it enables the firewall on a host that forwards packets, on a host that
passes bridged traffic through its firewall with `br_netfilter`, as Proxmox VE nodes do, or when
`hardening_ip_forwarding` is true. These checks for listening services and for forwarding skip a
host whose firewall blocks incoming connections already, because the role then only adds ports
and reloads nothing that would drop a rule.
The check for listening services sees TCP and UDP only, so protocols such as VRRP, GRE, ESP and
OSPF are blocked as well and need rules of their own.

Firewalld uses the zone assigned to an interface or a traffic source when one is configured. The
role only opens ports in the default zone and refuses configurations that may use other zones,
including assignments in NetworkManager profiles. Manage those firewalls separately with
`hardening_firewall_enabled: false`. Test reachability from the management network if custom
firewalld policies or rich rules apply.

The role further stops when the host forwards packets and forwarding is about to be turned off,
when a kernel module that is about to be blocked is loaded, unless the role blocks it already, when
a journald drop-in that is read after the role's would keep the journal off the disk, when
the umask of a Proxmox VE host would hide files from others, when the run does not become root
with sudo and `su` is about to be restricted, when FIPS mode is about to be enabled and the login
user has no RSA or ECDSA key in `~/.ssh/authorized_keys`, and when `ansible_become` is set as an
extra variable, which would run these checks as root.

The role also reads the result back. It stops before the SSH reload when `sshd -t` rejects the
whole configuration, and fails when sshd does not use the new settings because another file sets
them first. It also fails when a `Match` block loosens one of them for some users, groups or
addresses, such as `PasswordAuthentication yes` for an SFTP group, and names the lines, which it
reads as sshd does, including quoted directives. Set `hardening_ssh_match_overrides_allowed: true`
to keep such blocks. Each managed PAM auth stack needs `pam_faillock authfail` and either
`preauth` or `authsucc`. The password stack needs `pam_pwquality`. Only active lines count. For a
custom PAM stack, verify lockout and reset with a test account. The role compares the audit
rules in the kernel with its own, rule by rule, so a rule of another file with the same key does
not stand in for one of them, loads them again when some are missing, as after `auditctl -D`, and
fails when they are still missing; locked rules wait for the next reboot. With
`hardening_fips_enabled: true` it stops on a host where it cannot enable FIPS mode, and with the
firewall on it always checks that the default zone of firewalld blocks unlisted connections and
that no other zone has interface or source bindings.

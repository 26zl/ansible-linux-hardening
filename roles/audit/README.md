# audit

Scores a Linux server with [Lynis](https://github.com/CISOfy/lynis) and
[kernel-hardening-checker](https://github.com/a13xp0p0v/kernel-hardening-checker) and prints a
summary. It changes nothing except the Lynis log and report in `/var/log`, and installs `tar` where
it's missing.

```yaml
- name: Audit the web servers
  hosts: webservers
  become: true
  roles:
    - role: gh_26zl.linux_hardening.audit
```

The servers download both tools from GitHub. The
[reference](https://github.com/26zl/ansible-linux-hardening/blob/main/docs/reference.md#audit)
shows how to use a mirror instead.

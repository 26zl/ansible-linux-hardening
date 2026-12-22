# hardening

Hardens a Linux server: kernel parameters, SSH, accounts, sudo, audit rules, logging, file
permissions and the crypto policy. It stops before a change that would lock out its own run.

```yaml
- name: Harden the web servers
  hosts: webservers
  become: true
  roles:
    - role: gh_26zl.linux_hardening.hardening
      vars:
        hardening_profile: recommended    # basic, recommended or extreme
```

Read [Before the first run](https://github.com/26zl/ansible-linux-hardening/blob/main/docs/before-the-first-run.md)
first. The [reference](https://github.com/26zl/ansible-linux-hardening/blob/main/docs/reference.md)
has the areas and the main variables, and
`ansible-doc -t role gh_26zl.linux_hardening.hardening` prints all of them.

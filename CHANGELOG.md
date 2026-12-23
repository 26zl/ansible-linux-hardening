# Changelog

## Unreleased

On the Red Hat family, the role runs `sshd -t` before it sets the crypto policy and stops when the SSH
server rejects its configuration, which the restart that the policy change causes would turn into an
SSH server that stays down.

## 1.0.0 (2026-12-22)

First release: the `hardening` role with the profiles `basic`, `recommended` and `extreme`, and the
`audit` role, which scores a server with Lynis and kernel-hardening-checker.

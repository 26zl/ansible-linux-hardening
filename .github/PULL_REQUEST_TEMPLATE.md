## What changes

<!-- What the host looks like after this change, and why. -->

## Source

<!-- The CIS recommendation, STIG rule or other reference behind a new or changed setting. -->

## Checklist

- [ ] `yamllint .`, `ansible-lint` and `shellcheck tests/*.sh` pass
- [ ] `molecule test` passes on the distributions this touches
- [ ] A second run reports no changes, and check mode works on a host that was never hardened
- [ ] A setting that can lock someone out or stop a service has a safety check or is off by default
- [ ] README and docs are updated

# Security policy

## Supported versions

Security fixes go into `main` and the next stable release. Support covers the latest stable
[release](https://github.com/26zl/ansible-linux-hardening/releases). Review the
[changelog](CHANGELOG.md) for changes to safety checks or defaults, then
verify the new release artifact and upgrade one host using the
[production pilot](docs/before-the-first-run.md#production-pilot) before expanding the rollout.

## Reporting a vulnerability

Report it privately through GitHub: open the **Security** tab of the repository and choose
**Report a vulnerability**. Please do not open a public issue for it.

Useful in a report:

- the distribution and version of the affected host, and the ansible-core version
- the variables that differ from the defaults
- what the collection did, and what makes that a security problem

In scope is anything that leaves a host weaker than before the run, a safety check that lets a
lockout through, and a value of a fixed form, such as a umask, a group name or a port, that
reaches a shell or a configuration file unchecked. The role variables configure the hosts as root,
so whoever sets them is trusted; free-form ones such as `hardening_sysctl_overrides` are not
checked. A hardening setting you would like added is a feature request, not a vulnerability.

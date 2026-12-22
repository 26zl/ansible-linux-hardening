# Contributing

Use a disposable Linux guest or the Molecule scenario when testing changes to hardening. The
[testing guide](docs/testing.md) lists the tools, commands and supported test scenarios.

In a pull request, name the distributions and profiles affected, explain any change to a host's
settings and include the checks you ran. Add the relevant CIS or STIG reference when changing a
baseline setting. For changes to SSH, PAM, the firewall or boot-time settings, exercise the
affected path in a virtual machine and include the result.

Use the [security policy](SECURITY.md) for vulnerability reports. Remove host identifiers and
credentials from inventories, logs and test fixtures before sharing them.

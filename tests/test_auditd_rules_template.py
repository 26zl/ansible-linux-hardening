"""Tests of roles/hardening/templates/auditd.rules.j2, the system calls that the audit rules name on each architecture.

Usage, from the root of a checkout: python3 -m unittest discover --start-directory tests
They need Jinja2, which ansible-core installs, and are skipped without it.
"""

import os
import re
import unittest

try:
    import jinja2
except ImportError:
    jinja2 = None

TEMPLATES = os.path.join(os.path.dirname(__file__), "..", "roles", "hardening", "templates")


def render(architecture, userspace_bits):
    """The rules file for a host with these facts, with Ansible's bool filter and match test."""
    environment = jinja2.Environment(
        loader=jinja2.FileSystemLoader(TEMPLATES), trim_blocks=True, undefined=jinja2.StrictUndefined
    )
    environment.filters["bool"] = bool
    environment.tests["match"] = lambda value, pattern: re.match(pattern, value) is not None
    return environment.get_template("auditd.rules.j2").render(
        {
            "ansible_facts": {"architecture": architecture, "userspace_bits": userspace_bits},
            "__hardening_auditd_network_paths": [],
            "__hardening_auditd_mac_paths": [],
            "hardening_sudo_log_file": "/var/log/sudo.log",
            "hardening_auditd_immutable": False,
        }
    )


def syscalls(text):
    """The system calls of each architecture and key, such as {('b32', 'perm_mod'): {'chmod', ...}}."""
    rules = {}
    for line in text.splitlines():
        match = re.match(r"-a always,exit -F arch=(b32|b64) -S (\S+) .*-k (\S+)$", line)
        if match:
            arch, names, key = match.groups()
            rules.setdefault((arch, key), set()).update(names.split(","))
    return rules


LEGACY = {"chmod", "chown", "lchown", "creat", "open", "unlink", "rename"}
WIDE = {"chown32", "lchown32", "fchown32", "truncate64", "ftruncate64"}


@unittest.skipIf(jinja2 is None, "needs Jinja2")
class AuditRulesTemplateTest(unittest.TestCase):
    def names(self, architecture, userspace_bits):
        """All system calls of each architecture of the rules."""
        names = {}
        for (arch, _key), calls in syscalls(render(architecture, userspace_bits)).items():
            names.setdefault(arch, set()).update(calls)
        return names

    def test_x86_64_covers_both_interfaces(self):
        names = self.names("x86_64", "64")
        self.assertEqual(set(names), {"b64", "b32"})
        self.assertTrue(LEGACY <= names["b64"])
        self.assertFalse(WIDE & names["b64"])
        self.assertTrue(LEGACY | WIDE <= names["b32"])

    def test_x86_64_ownership_rules(self):
        rules = syscalls(render("x86_64", "64"))
        self.assertEqual(rules[("b64", "perm_mod")] & {"chown", "lchown", "fchown", "fchownat", "chown32"},
                         {"chown", "lchown", "fchown", "fchownat"})
        self.assertTrue({"chown", "lchown", "fchown", "fchownat", "chown32", "lchown32", "fchown32"}
                        <= rules[("b32", "perm_mod")])

    def test_aarch64_with_a_64_bit_userland(self):
        names = self.names("aarch64", "64")
        self.assertEqual(set(names), {"b64"})
        self.assertFalse((LEGACY | WIDE) & names["b64"])
        self.assertTrue({"fchmodat", "fchownat", "openat", "unlinkat", "renameat2"} <= names["b64"])

    # 32-bit Raspberry Pi OS on a 64-bit kernel: every program uses the 32-bit calls, and a 64-bit one can still run.
    def test_aarch64_with_a_32_bit_userland(self):
        names = self.names("aarch64", "32")
        self.assertEqual(set(names), {"b64", "b32"})
        self.assertFalse((LEGACY | WIDE) & names["b64"])
        self.assertTrue(LEGACY | WIDE <= names["b32"])

    def test_32_bit_arm_kernel(self):
        names = self.names("armv7l", "32")
        self.assertEqual(set(names), {"b32"})
        self.assertTrue(LEGACY | WIDE <= names["b32"])

    # Their system call tables have renameat2 but no renameat, and auditctl refuses a name that its table lacks.
    def test_architectures_without_the_oldest_calls(self):
        for architecture in ("riscv64", "loongarch64"):
            with self.subTest(architecture=architecture):
                names = self.names(architecture, "64")
                self.assertEqual(set(names), {"b64"})
                self.assertFalse((LEGACY | WIDE | {"renameat"}) & names["b64"])
                self.assertTrue({"unlinkat", "renameat2"} <= names["b64"])

    def test_renameat_where_the_tables_have_it(self):
        for architecture, bits in (("x86_64", "64"), ("aarch64", "64"), ("aarch64", "32"), ("armv7l", "32")):
            with self.subTest(architecture=architecture, bits=bits):
                for arch, calls in self.names(architecture, bits).items():
                    self.assertIn("renameat", calls, arch)

    def test_other_64_bit_architectures_keep_the_oldest_calls(self):
        for architecture in ("ppc64le", "s390x"):
            with self.subTest(architecture=architecture):
                names = self.names(architecture, "64")
                self.assertEqual(set(names), {"b64"})
                self.assertTrue(LEGACY <= names["b64"])
                self.assertFalse(WIDE & names["b64"])

    def test_every_architecture_has_the_same_keys(self):
        keys = {key for _arch, key in syscalls(render("x86_64", "64"))}
        for architecture, bits in (("aarch64", "64"), ("aarch64", "32"), ("armv7l", "32"), ("riscv64", "64")):
            with self.subTest(architecture=architecture, bits=bits):
                for arch in {arch for arch, _key in syscalls(render(architecture, bits))}:
                    self.assertEqual({key for a, key in syscalls(render(architecture, bits)) if a == arch}, keys)


if __name__ == "__main__":
    unittest.main()

"""Tests of roles/hardening/files/audit_rules_missing.py, the comparison of audit rules with the rules in the kernel.

Usage, from the root of a checkout: python3 -m unittest discover --start-directory tests
"""

import base64
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "roles", "hardening", "files", "audit_rules_missing.py")
SPEC = importlib.util.spec_from_file_location("audit_rules_missing", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
missing = MODULE.audit_rules_missing
# Rules files and auditctl -l listings taken from hosts.
DATA = os.path.join(os.path.dirname(__file__), "audit_rules")


def read(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as text:
        return text.read()

# Rules as a rules file writes them.
RULES = """# Managed by Ansible
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers.d -p wa -k scope
-a always,exit -F arch=b64 -S chown,lchown,fchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chown,lchown,fchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-w /usr/bin/kmod -p x -k kernel_modules

-e 2
"""

# The same rules as auditctl -l lists them: system calls in the order of their numbers, the key as a field of a
# system call rule, and an unset login ID as -1.
LOADED = """-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=time-change
-w /etc/localtime -p wa -k time-change
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers.d -p wa -k scope
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=-1 -F key=perm_mod
-a always,exit -F arch=b32 -S lchown,fchown,chown,fchownat -F auid>=1000 -F auid!=-1 -F key=perm_mod
-a always,exit -F arch=b64 -S open,truncate,ftruncate,creat,openat -F exit=-EACCES -F auid>=1000 -F auid!=-1 -F key=access
-w /usr/bin/kmod -p x -k kernel_modules
"""


def without(text, line):
    lines = text.splitlines()
    lines.remove(line)
    return "\n".join(lines) + "\n"


class AuditRulesMissingTest(unittest.TestCase):
    def test_every_rule_loaded(self):
        self.assertEqual(missing(RULES, LOADED), [])

    def test_no_rules_loaded(self):
        expected = [line for line in RULES.splitlines() if line.startswith(("-a", "-w"))]
        self.assertEqual(missing(RULES, "No rules\n"), expected)
        self.assertEqual(missing(RULES, ""), expected)

    def test_a_rule_hidden_by_another_rule_with_the_same_key(self):
        # Another file's rules carry the keys identity and time-change too, so a count of rules per key finds none
        # missing.
        loaded = without(LOADED, "-w /etc/passwd -p wa -k identity") + "-w /etc/nsswitch.conf -p wa -k identity\n"
        self.assertEqual(missing(RULES, loaded), ["-w /etc/passwd -p wa -k identity"])
        rule = "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=time-change"
        loaded = without(LOADED, rule) + "-a always,exit -F arch=b64 -S clock_adjtime -F key=time-change\n"
        self.assertEqual(
            missing(RULES, loaded),
            ["-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change"],
        )

    def test_a_rule_that_differs_in_one_part(self):
        rule = "-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=-1 -F key=perm_mod"
        expected = ["-a always,exit -F arch=b64 -S chown,lchown,fchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod"]
        for changed in [
            rule.replace("auid>=1000", "auid>=500"),
            rule.replace("-S chown,", "-S "),
            rule.replace("key=perm_mod", "key=other"),
            rule.replace("always,exit", "never,exit"),
            rule + " -F success=1",
        ]:
            with self.subTest(changed=changed):
                self.assertEqual(missing(RULES, without(LOADED, rule) + changed + "\n"), expected)
        watch = "-w /etc/localtime -p wa -k time-change"
        for changed in ["-w /etc/localtime -p w -k time-change", "-w /etc/localtime -p wa -k other"]:
            with self.subTest(changed=changed):
                self.assertEqual(missing(RULES, without(LOADED, watch) + changed + "\n"), [watch])

    def test_spellings_of_the_same_rule(self):
        pairs = [
            ("-a always,exit -F arch=b64 -S mount -F auid!=unset -k m",
             "-a always,exit -F arch=b64 -S mount -F auid!=4294967295 -F key=m"),
            ("-a always,exit -F arch=b64 -S chmod -F a1&04000 -k s", "-a always,exit -F arch=b64 -S chmod -F a1&0x800 -F key=s"),
            ("-a always,exit -F arch=b64 -S chmod -F a1&2048 -k s", "-a always,exit -F arch=b64 -S chmod -F a1&0x800 -F key=s"),
            ("-a always,exit -F arch=b64 -S mount -F auid>=1000 -k m", "-a always,exit -F arch=b64 -S mount -F auid>=0x3e8 -F key=m"),
            ("-a always,exit -F arch=b64 -S mount -F auid>=01750 -k m", "-a always,exit -F arch=b64 -S mount -F auid>=1000 -F key=m"),
            ("-a exit,always -S open -S close -F arch=b64 -k o", "-a always,exit -F arch=b64 -S close,open -F key=o"),
            ("-a always,exit -F arch=b64 -S mount -k a -k b", "-a always,exit -F arch=b64 -S mount -F key=b -F key=a"),
            ("-w /etc/shadow -p aw -k identity", "-w /etc/shadow -p wa -k identity"),
            ("-a always,exit -F path=/etc/shadow -F perm=wa -k identity", "-w /etc/shadow -p wa -k identity"),
            ("-w /etc/cron.d/ -p wa -k cron", "-w /etc/cron.d -p wa -k cron"),
            ("-w /etc/hosts -k hosts", "-w /etc/hosts -p rwxa -k hosts"),
        ]
        for rule, listed in pairs:
            with self.subTest(rule=rule):
                self.assertEqual(missing(rule, listed), [])

    def test_a_directory_field_is_not_a_path_field(self):
        rule = "-a always,exit -F arch=b64 -S execve -F dir=/tmp -k exec"
        self.assertEqual(missing(rule, "-a always,exit -F arch=b64 -S execve -F dir=/tmp -F key=exec"), [])
        self.assertEqual(missing(rule, "-a always,exit -F arch=b64 -S execve -F path=/tmp -F key=exec"), [rule])

    def test_lines_that_add_no_rule(self):
        self.assertEqual(missing("-D\n-b 8192\n--backlog_wait_time 60000\n-f 1\n-e 2\n# -w /etc/passwd\n\n", ""), [])

    def test_a_kernel_listing_of_the_role_rules(self):
        # The rules file of the role and auditctl -l on Rocky Linux 10.3 (audit 4.2.1) after a run of the recommended
        # profile. The kernel lists each rule once, so taking any listed rule away leaves exactly one rule of the file
        # missing, and every rule of the file goes missing that way once.
        rules, loaded = read("rocky10.rules"), read("rocky10.loaded")
        self.assertEqual(missing(rules, loaded), [])
        gone = []
        for line in loaded.splitlines():
            with self.subTest(line=line):
                result = missing(rules, without(loaded, line))
                self.assertEqual(len(result), 1)
                gone.extend(result)
        expected = [line for line in rules.splitlines() if line.startswith(("-a", "-w"))]
        self.assertEqual(sorted(gone), sorted(expected))
        # A rule of another file with the key of the missing rule, which a count of rules per key took for it.
        rule = "-w /etc/localtime -p wa -k time-change"
        hidden = without(loaded, rule) + "-w /etc/hardening-check -p wa -k time-change\n"
        self.assertEqual(missing(rules, hidden), [rule])

    def test_the_program_reads_the_rules_from_auditctl(self):
        watch = "-w /etc/passwd -p wa -k identity"
        with tempfile.TemporaryDirectory() as directory:
            auditctl = os.path.join(directory, "auditctl")
            listing = os.path.join(directory, "loaded")
            with open(listing, "w", encoding="utf-8") as text:
                text.write(without(LOADED, watch))
            with open(auditctl, "w", encoding="utf-8") as text:
                text.write('#!/bin/sh\n[ "$*" = -l ] && exec cat "{}"\nexit 1\n'.format(listing))
            os.chmod(auditctl, 0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"])
            command = [sys.executable, SCRIPT, base64.b64encode(RULES.encode()).decode()]
            result = subprocess.run(command, capture_output=True, text=True, env=env, check=True)
            self.assertEqual(result.stdout.splitlines(), [watch])
            # Without a listing the task has to fail, not to report that every rule is loaded.
            os.remove(listing)
            result = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()

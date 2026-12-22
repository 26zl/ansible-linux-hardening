"""Tests for the lockout calls the role checks in each PAM auth file."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "roles/hardening/files/pam_faillock.py"
PREAUTH = "auth requisite pam_faillock.so preauth"
AUTHFAIL = "auth [default=die] pam_faillock.so authfail"


class PamFaillockTests(unittest.TestCase):
    def check_stacks(self, *stacks):
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = [Path(tmpdir) / f"pam-stack-{index}" for index in range(len(stacks))]
            for path, stack in zip(paths, stacks):
                path.write_text(stack, encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), *paths], capture_output=True, text=True, check=True)
            return [Path(path).name for path in result.stdout.splitlines()]

    def test_requires_failure_recording_in_each_auth_stack(self):
        incomplete = f"{PREAUTH}\n# {AUTHFAIL}\naccount required pam_faillock.so\n"
        complete = f"{PREAUTH}\n{AUTHFAIL}\n"
        self.assertEqual(self.check_stacks(complete, incomplete), ["pam-stack-1"])

    def test_requires_a_lock_check(self):
        self.assertEqual(self.check_stacks(AUTHFAIL), ["pam-stack-0"])

    def test_accepts_the_authsucc_layout(self):
        authsucc = "auth sufficient pam_faillock.so authsucc"
        self.assertEqual(self.check_stacks(f"{AUTHFAIL}\n{authsucc}\n"), [])

    def test_authfail_must_be_an_effective_option_of_the_faillock_module(self):
        for line in (
            "auth required pam_unix.so pam_faillock.so authfail",
            "auth required pam_faillock.so preauth # authfail",
            "auth required pam_faillock.so [dir=/tmp/authfail authfail]",
            "auth required pam_faillock.so authfail preauth",
            "auth include /etc/pam.d/pam_faillock.so authfail",
            "account required pam_faillock.so authfail",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.check_stacks(f"{PREAUTH}\n{line}\n"), ["pam-stack-0"])

    def test_accepts_absolute_module_paths_and_continued_lines(self):
        continued = "  -AUTH [default=die] /usr/lib64/security/pam_faillock.so \\\n    [authfail] silent # Track failures\n"
        self.assertEqual(self.check_stacks(f"{PREAUTH}\n{continued}"), [])


if __name__ == "__main__":
    unittest.main()

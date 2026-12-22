"""Tests of roles/hardening/files/sshd_match_overrides.py, the check of Match blocks in the SSH server configuration.

Usage, from the root of a checkout: python3 -m unittest discover --start-directory tests
"""

import contextlib
import importlib.util
import io
import os
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "roles", "hardening", "files", "sshd_match_overrides.py")
SPEC = importlib.util.spec_from_file_location("sshd_match_overrides", SCRIPT)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

# The values of the recommended profile, as the role passes them.
HARDENED = {
    "permitrootlogin": "no",
    "passwordauthentication": "no",
    "permitemptypasswords": "no",
    "pubkeyauthentication": "yes",
    "hostbasedauthentication": "no",
    "ignorerhosts": "yes",
    "permituserenvironment": "no",
    "gssapiauthentication": "no",
    "x11forwarding": "no",
    "allowtcpforwarding": "no",
    "allowstreamlocalforwarding": "no",
    "allowagentforwarding": "no",
    "maxauthtries": "4",
    "maxsessions": "10",
    "maxstartups": "10:30:60",
    "logingracetime": "60",
    "clientaliveinterval": "300",
    "clientalivecountmax": "3",
    "tcpkeepalive": "no",
    "compression": "no",
    "loglevel": "verbose",
    "banner": "/etc/issue.net",
}


class MatchOverridesTest(unittest.TestCase):
    def check(self, files, hardened=None):
        """Write the files into a directory that stands in for /etc/ssh and return the lines the script prints."""
        with tempfile.TemporaryDirectory() as directory:
            CHECK.SSH_DIR = directory
            for name, text in files.items():
                path = os.path.join(directory, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as config:
                    config.write(text)
            arguments = ["--config", os.path.join(directory, "sshd_config")]
            arguments += ["{}={}".format(key, value) for key, value in (hardened or HARDENED).items()]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                CHECK.main(arguments)
            return [line.replace(directory + os.sep, "") for line in output.getvalue().splitlines()]

    def test_settings_outside_match_blocks_are_left_to_sshd_t(self):
        self.assertEqual(self.check({"sshd_config": "PasswordAuthentication yes\nX11Forwarding yes\n"}), [])

    def test_a_looser_setting_in_a_drop_in(self):
        files = {
            "sshd_config": "Include sshd_config.d/*.conf\n",
            "sshd_config.d/50-sftp.conf": "Match Group sftp\n    PasswordAuthentication yes\n    X11Forwarding no\n",
        }
        self.assertEqual(
            self.check(files),
            ["sshd_config.d/50-sftp.conf line 2: PasswordAuthentication yes"
             " in Match Group sftp (sshd_config.d/50-sftp.conf line 1)"],
        )

    def test_a_match_block_ends_with_its_file(self):
        files = {
            "sshd_config": "Include sshd_config.d/*.conf\n",
            "sshd_config.d/10-a.conf": "Match User a\n    MaxAuthTries 2\n",
            "sshd_config.d/20-b.conf": "PasswordAuthentication yes\n",
        }
        self.assertEqual(self.check(files), [])

    def test_an_include_inside_a_match_block(self):
        files = {
            "sshd_config": "Match Group sftp\n    Include extra.conf\n",
            "extra.conf": "AllowTcpForwarding yes\n",
        }
        self.assertEqual(
            self.check(files),
            ["extra.conf line 1: AllowTcpForwarding yes in Match Group sftp (sshd_config line 1)"],
        )

    def test_stricter_and_equal_values(self):
        text = (
            "Match Address 192.0.2.0/24\n"
            "    MaxAuthTries=2\n"
            '    PermitRootLogin "no"\n'
            "    ClientAliveInterval 1m\n"
            "    LogLevel DEBUG3\n"
            "    Banner /etc/other\n"
            "    # PasswordAuthentication yes\n"
            "    X11Forwarding no # a comment\n"
        )
        self.assertEqual(self.check({"sshd_config": text}), [])

    def test_looser_values(self):
        settings = [
            "PermitRootLogin without-password",
            "MaxSessions 11",
            "ClientAliveInterval 6m",
            "ClientAliveCountMax 0",
            "LogLevel INFO",
            "Banner none",
            "IgnoreRhosts shosts-only",
            "AllowAgentForwarding yes",
            "AllowStreamLocalForwarding all",
            "PermitEmptyPasswords yes",
            "HostbasedAuthentication yes",
            "GSSAPIAuthentication yes",
            "MaxAuthTries many",
        ]
        text = "Match User a\n" + "".join("    {}\n".format(setting) for setting in settings)
        expected = [
            "sshd_config line {}: {} in Match User a (sshd_config line 1)".format(number, setting)
            for number, setting in enumerate(settings, start=2)
        ]
        self.assertEqual(self.check({"sshd_config": text}), expected)

    def test_the_order_of_root_logins(self):
        hardened = dict(HARDENED, permitrootlogin="prohibit-password", allowtcpforwarding="yes")
        text = (
            "Match User a\n    PermitRootLogin forced-commands-only\n    AllowTcpForwarding yes\n"
            "Match User b\n    PermitRootLogin yes\n"
        )
        self.assertEqual(
            self.check({"sshd_config": text}, hardened),
            ["sshd_config line 5: PermitRootLogin yes in Match User b (sshd_config line 4)"],
        )

    def test_an_empty_value_is_not_checked(self):
        text = "Match all\n    Banner none\n    PasswordAuthentication yes\n"
        self.assertEqual(
            self.check({"sshd_config": text}, dict(HARDENED, banner="")),
            ["sshd_config line 3: PasswordAuthentication yes in Match all (sshd_config line 1)"],
        )

    def test_includes_in_sorted_order_without_hidden_files_or_directories(self):
        files = {
            "sshd_config": "Include sshd_config.d/*.conf missing/*.conf\n",
            "sshd_config.d/b.conf": "Match User b\n    X11Forwarding yes\n",
            "sshd_config.d/a.conf": "Match User a\n    X11Forwarding yes\n",
            "sshd_config.d/.hidden.conf": "Match User h\n    X11Forwarding yes\n",
            "sshd_config.d/directory.conf/file": "",
        }
        self.assertEqual(
            self.check(files),
            [
                "sshd_config.d/a.conf line 2: X11Forwarding yes in Match User a (sshd_config.d/a.conf line 1)",
                "sshd_config.d/b.conf line 2: X11Forwarding yes in Match User b (sshd_config.d/b.conf line 1)",
            ],
        )

    def test_lines_read_as_sshd_reads_them(self):
        # sshd -T applies each of these as the value on the right (OpenSSH 8.7p1, 10.0p2 and 10.5p1).
        settings = [
            ('"PasswordAuthentication" yes', "PasswordAuthentication yes"),
            ('X11"Forwarding" yes', "X11Forwarding yes"),
            ("= AllowTcpForwarding yes", "AllowTcpForwarding yes"),
            ("\t=\tAllowAgentForwarding yes", "AllowAgentForwarding yes"),
            ('MaxAuthTries "1"0', "MaxAuthTries 10"),
            ("ClientAliveInterval 1'0'm", "ClientAliveInterval 10m"),
            ("MaxSessions\t'2'0", "MaxSessions 20"),
            ('PermitRootLogin y"e"s # a comment', "PermitRootLogin yes"),
        ]
        text = "Match User a\n" + "".join("    {}\n".format(line) for line, _ in settings)
        expected = [
            "sshd_config line {}: {} in Match User a (sshd_config line 1)".format(number, applied)
            for number, (_, applied) in enumerate(settings, start=2)
        ]
        self.assertEqual(self.check({"sshd_config": text}), expected)

    def test_quoted_match_and_include_lines_and_crlf(self):
        files = {
            "sshd_config": '"Match" Group sftp\r\n    "Include" extra.conf\r\n',
            "extra.conf": "PasswordAuthentication=yes\r\n",
        }
        self.assertEqual(
            self.check(files),
            ["extra.conf line 1: PasswordAuthentication yes in Match Group sftp (sshd_config line 1)"],
        )

    def test_lines_that_sshd_skips(self):
        text = (
            "Match User a\n"
            '    "#PasswordAuthentication" yes\n'
            '    "X11Forwarding yes\n'
            "    = = AllowTcpForwarding yes\n"
        )
        self.assertEqual(self.check({"sshd_config": text}), [])


if __name__ == "__main__":
    unittest.main()

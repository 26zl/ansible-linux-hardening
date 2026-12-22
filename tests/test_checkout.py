"""Tests that the playbooks and roles run from a checkout, where the collection is not installed.

The README and an AAP project run playbooks/harden.yml from the repository itself, and ansible.cfg then finds the roles by
their short names. Nothing finds the plugins of the collection there, so a role that uses one under the name of the
collection fails on every host, which a test with the collection installed does not show.

Usage, from the root of a checkout: python3 -m unittest discover --start-directory tests
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTION = "gh_26zl.linux_hardening."


class CheckoutTest(unittest.TestCase):
    def test_no_name_that_needs_the_collection_installed(self):
        files = [path for name in ("playbooks", "roles") for path in sorted((ROOT / name).rglob("*")) if path.is_file()]
        self.assertGreater(len(files), 30)
        found = [
            "{}:{}: {}".format(path.relative_to(ROOT), number, line.strip())
            for path in files
            if path.suffix not in (".pyc", ".md")
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
            if COLLECTION in line
        ]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()

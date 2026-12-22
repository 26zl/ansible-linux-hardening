"""Print the audit rules of the role that the kernel has not loaded, compared rule by rule.

Usage: audit_rules_missing.py RULES

RULES is the rules file of the role, encoded in Base64. Its -a and -w rules are compared with the rules that
auditctl -l lists, one by one, and those that the kernel does not have are printed as the file writes them. A rule
counts as loaded when the kernel has a rule with the same list and action, system calls, fields, path, permissions
and keys, in any order and however auditctl -l writes them. Another rule with the same key does not stand in for it.
Runs on Python 3.6 and later, with the standard library only.
"""

import base64
import os
import re
import subprocess
import sys

# A field of -F or -C: its name, its operator and its value, such as auid>=1000 or a1&04000.
FIELD = re.compile(r"([A-Za-z0-9_]+)(!=|>=|<=|&=|=|>|<|&)(.*)$")
# A number as auditctl reads one with strtol(): hexadecimal, octal with a leading zero, or decimal.
NUMBER = re.compile(r"(-?)(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")


def _value(text):
    """A field value in one form: the kernel keeps 32 bits, and auditctl -l writes an unset ID as -1."""
    if text == "unset":
        return -1
    match = NUMBER.match(text)
    if not match:
        return text
    sign, digits = match.groups()
    if digits[:2].lower() == "0x":
        number = int(digits, 16)
    elif digits.startswith("0"):
        number = int(digits, 8)
    else:
        number = int(digits)
    number = (-number if sign else number) & 0xFFFFFFFF
    return number - (1 << 32) if number >= 1 << 31 else number


def _path(text):
    return text.rstrip("/") or "/"


def _rule(line):
    """A rule as a value to compare, or None for a line that adds no rule."""
    words = line.split()
    if not words or words[0] not in ("-a", "-A", "-w"):
        return None
    lists = path = perms = None
    path_field = "path"
    syscalls, fields, keys = set(), set(), set()
    # Each option with the word after it; an option at the end of a line gets an empty value.
    for option, value in zip(words[0::2], words[1::2] + [""] * (len(words) % 2)):
        if option in ("-a", "-A"):
            lists = frozenset(value.split(","))
        elif option == "-w":
            path = _path(value)
        elif option == "-p":
            perms = value
        elif option == "-k":
            keys.add(value)
        elif option == "-S":
            syscalls.update(value.split(","))
        elif option in ("-F", "-C") and FIELD.match(value):
            name, operator, text = FIELD.match(value).groups()
            if option == "-F" and name == "key" and operator == "=":
                keys.add(text)
            elif option == "-F" and name in ("path", "dir") and operator == "=" and path is None:
                path, path_field = _path(text), name
            elif option == "-F" and name == "perm" and operator == "=" and perms is None:
                perms = text
            else:
                fields.add((option, name, operator, _value(text)))
        else:
            fields.add((option, value))
    # A watch, however it is written: auditctl -l lists "-a always,exit -F path=... -F perm=..." as -w ... -p ...,
    # for a file (path) and a directory (dir) alike. Without -p a watch has every permission.
    if path is not None and not syscalls and not fields and lists in (None, frozenset(("always", "exit"))):
        return ("watch", path, frozenset(perms or "rwxa"), frozenset(keys))
    if path is not None:
        fields.add(("-F", path_field, "=", path))
    if perms is not None:
        fields.add(("-F", "perm", "=", perms))
    return ("rule", lists, frozenset(syscalls), frozenset(fields), frozenset(keys))


def audit_rules_missing(rules, loaded):
    """Return the -a and -w rules of the text rules that are not among the rules listed in loaded."""
    present = {_rule(line) for line in (loaded or "").splitlines()}
    missing = []
    for line in (rules or "").splitlines():
        rule = _rule(line)
        if rule is not None and rule not in present:
            missing.append(line.strip())
    return missing


if __name__ == "__main__":
    role_rules = base64.b64decode(sys.argv[1]).decode("utf-8")
    # A login as root over SSH may leave the sbin directories out of the PATH.
    env = dict(os.environ, PATH=os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin")
    listing = subprocess.run(["auditctl", "-l"], stdout=subprocess.PIPE, universal_newlines=True, check=True, env=env).stdout
    for missing_rule in audit_rules_missing(role_rules, listing):
        print(missing_rule)

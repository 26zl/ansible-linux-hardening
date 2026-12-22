"""Print the PAM auth files missing a failure recorder or lock check."""

import re
import sys
from pathlib import Path


PAM_TOKEN = re.compile(r"\[((?:\\\]|[^]])*)\]|([^ \t]+)")
FAILLOCK_MODES = {"preauth", "authfail", "authsucc"}


def pam_lines(text):
    """Join continued PAM lines and discard comments."""
    pending = ""
    for raw in text.split("\n"):
        line, comment, _ = raw.partition("#")
        line = line.strip(" \t")
        if not line:
            continue
        if not comment and line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        yield pending + line
        pending = ""


def has_faillock_calls(text):
    modes = set()
    for line in pam_lines(text):
        tokens = [token[2] if token[1] is None else token[1].replace(r"\]", "]") for token in PAM_TOKEN.finditer(line)]
        if len(tokens) < 4:
            continue
        kind, control, module, *options = tokens
        if kind.lower() not in {"auth", "-auth"} or control.lower() in {"include", "substack"}:
            continue
        if module.rsplit("/", 1)[-1] != "pam_faillock.so":
            continue
        # The last mode argument selects the action taken by this call.
        mode = next((option for option in reversed(options) if option in FAILLOCK_MODES), None)
        if mode:
            modes.add(mode)
    return "authfail" in modes and bool(modes & {"preauth", "authsucc"})


if __name__ == "__main__":
    for path in map(Path, sys.argv[1:]):
        if not has_faillock_calls(path.read_text(encoding="utf-8", errors="surrogateescape")):
            print(path)

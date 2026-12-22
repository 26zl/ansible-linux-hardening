"""List the settings of Match blocks in the SSH server configuration that are weaker than the hardened ones.

Usage: sshd_match_overrides.py [--config FILE] KEYWORD=VALUE ...

Each argument names a keyword in lower case and the value that the role sets for it, which an empty value
leaves unchecked. The configuration is read as sshd reads it: each line is split into its keyword and arguments
as sshd splits it (quotes, escapes and an equals sign after the keyword), Include lines are followed, relative
paths are taken from /etc/ssh, and a Match block ends at the end of the file it starts in. For every line inside a Match
block that sets one of the keywords to a value that allows more than the hardened one, a line is printed with
the file, the line number, the setting and the Match criteria. Nothing is printed when the Match blocks keep to
the hardened settings or tighten them. Runs on Python 3.6 and later, with the standard library only.
"""

import glob
import os
import sys

SSH_DIR = "/etc/ssh"
# The include depth at which sshd gives up.
MAX_DEPTH = 16

# Keywords whose permissive value is anything but "no".
NO_IS_STRICT = {
    "allowagentforwarding",
    "allowstreamlocalforwarding",
    "allowtcpforwarding",
    "gssapiauthentication",
    "hostbasedauthentication",
    "passwordauthentication",
    "permitemptypasswords",
    "x11forwarding",
}
# From the strictest value to the most permissive one.
ROOT_LOGIN = ["no", "forced-commands-only", "prohibit-password", "yes"]
# From the least logging to the most.
LOG_LEVELS = ["quiet", "fatal", "error", "info", "verbose", "debug1", "debug2", "debug3"]
TIME_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
CHECKED = NO_IS_STRICT | {
    "banner",
    "clientalivecountmax",
    "clientaliveinterval",
    "ignorerhosts",
    "loglevel",
    "maxauthtries",
    "maxsessions",
    "permitrootlogin",
}


# What sshd's strdelim() ends a keyword at, and what its argv_split() separates the arguments with.
WHITESPACE = " \t\r\n"
BLANKS = " \t"


def strdelim(text):
    """Take the first word off a line as sshd's strdelim() does: return the word and the rest of the line.

    The word ends at whitespace or at an equals sign, and one equals sign is taken with the whitespace around it, so
    "Keyword=value" and "Keyword = value" read alike. A double quote opens a part that runs to the next double quote,
    spaces included, and both quotes are dropped. A quote that is never closed returns None: sshd skips that line.
    """
    end = 0
    while end < len(text) and text[end] not in WHITESPACE + '"=':
        end += 1
    if end == len(text):
        return text, ""
    if text[end] == '"':
        close = text.find('"', end + 1)
        if close < 0:
            return None
        return text[:end] + text[end + 1:close], text[close + 1:].lstrip(WHITESPACE)
    rest = text[end + 1:].lstrip(WHITESPACE)
    if text[end] != "=" and rest.startswith("="):
        rest = rest[1:].lstrip(WHITESPACE)
    return text[:end], rest


def argv_split(text):
    """Split the arguments of a line as sshd's argv_split() does.

    Words are separated by spaces and tabs. A single or double quote anywhere in a word opens a part that runs to the
    same quote, spaces included; the quotes are dropped and the word goes on after them, so "1"0 is 10. A backslash
    keeps a quote, a backslash or, outside quotes, a space that follows it, and is kept itself before anything else.
    A # that starts a word ends the line.
    """
    words = []
    position = 0
    while position < len(text):
        if text[position] in BLANKS:
            position += 1
            continue
        if text[position] == "#":
            break
        word = ""
        quote = None
        while position < len(text):
            char = text[position]
            following = text[position + 1:position + 2]
            if char == "\\" and (following in ("'", '"', "\\") or (quote is None and following == " ")):
                word += following
                position += 2
                continue
            if quote is None and char in BLANKS:
                break
            if quote is None and char in "'\"":
                quote = char
            elif char == quote:
                quote = None
            else:
                word += char
            position += 1
        words.append(word)
    return words


def split_line(line):
    """Return the keyword and the arguments of a line as sshd reads them, or None for a line that sshd skips."""
    first = strdelim(line.rstrip(WHITESPACE + "\f"))
    # A line that starts with whitespace or with an equals sign gives an empty first word, and sshd takes the next.
    if first is not None and not first[0]:
        first = strdelim(first[1])
    if first is None or not first[0] or first[0].startswith("#"):
        return None
    return first[0], argv_split(first[1])


def seconds(text):
    """Read a time as sshd does, such as 300, 5m or 1h30m."""
    if not text:
        raise ValueError(text)
    total = 0
    number = ""
    for char in text.lower():
        if char.isdigit():
            number += char
        elif number and char in TIME_UNITS:
            total += int(number) * TIME_UNITS[char]
            number = ""
        else:
            raise ValueError(text)
    if number:
        total += int(number)
    return total


def weaker(keyword, hardened, value):
    """Tell whether a value allows more than the hardened value of the keyword."""
    value = value.lower()
    hardened = hardened.lower()
    if keyword in NO_IS_STRICT:
        return hardened == "no" and value != "no"
    if keyword == "ignorerhosts":
        return hardened == "yes" and value != "yes"
    if keyword == "permitrootlogin":
        value = "prohibit-password" if value == "without-password" else value
        if value not in ROOT_LOGIN:
            return True
        return ROOT_LOGIN.index(value) > ROOT_LOGIN.index(hardened)
    if keyword == "loglevel":
        value = "debug1" if value == "debug" else value
        if value not in LOG_LEVELS:
            return True
        return LOG_LEVELS.index(value) < LOG_LEVELS.index(hardened)
    if keyword == "banner":
        return hardened != "none" and value == "none"
    try:
        number = seconds(value) if keyword == "clientaliveinterval" else int(value)
    except ValueError:
        return True
    limit = seconds(hardened) if keyword == "clientaliveinterval" else int(hardened)
    # A client alive interval or count of 0 turns the check of idle clients off.
    if keyword in ("clientaliveinterval", "clientalivecountmax") and limit > 0 and number == 0:
        return True
    return number > limit


def read_lines(path):
    try:
        # sshd ends a line at a newline only: no newline translation, which would end one at a lone \r too.
        with open(path, encoding="utf-8", errors="replace", newline="") as config:
            return config.read().split("\n")
    except OSError as error:
        sys.exit("cannot read {}: {}".format(path, error.strerror))


def scan(path, match, depth, hardened, found):
    """Read one file, starting inside the Match block of the line that included it, if any."""
    if depth > MAX_DEPTH:
        sys.exit("{}: too many nested Include lines".format(path))
    for number, line in enumerate(read_lines(path), start=1):
        fields = split_line(line)
        if fields is None:
            continue
        name, arguments = fields
        keyword = name.lower()
        if keyword == "match":
            match = "Match {} ({} line {})".format(" ".join(arguments), path, number)
        elif keyword == "include":
            for pattern in arguments:
                if not pattern.startswith(("/", "~")):
                    pattern = os.path.join(SSH_DIR, pattern)
                for name in sorted(glob.glob(pattern)):
                    if os.path.isfile(name):
                        scan(name, match, depth + 1, hardened, found)
        elif match and keyword in hardened and arguments and weaker(keyword, hardened[keyword], arguments[0]):
            found.append("{} line {}: {} {} in {}".format(path, number, name, arguments[0], match))


def main(arguments):
    config = os.path.join(SSH_DIR, "sshd_config")
    if arguments[:1] == ["--config"] and len(arguments) > 1:
        config = arguments[1]
        arguments = arguments[2:]
    hardened = {}
    for argument in arguments:
        keyword, _, value = argument.partition("=")
        if not keyword or "=" not in argument:
            sys.exit(__doc__)
        if keyword in CHECKED and value:
            hardened[keyword] = value
    found = []
    scan(config, None, 0, hardened, found)
    for line in found:
        print(line)


if __name__ == "__main__":
    main(sys.argv[1:])

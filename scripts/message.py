#!/usr/bin/env python3
"""devmemory message check: points out wording that reads as machine-written or padded.

  message check <file|->

It is a style checklist, not an AI detector. Nothing leaves the computer.
"""
import re
import sys
from pathlib import Path

PHRASES = (
    "i hope this email finds you well", "i hope this message finds you well", "i wanted to reach out",
    "don't hesitate", "do not hesitate", "as per your", "rest assured", "i'm excited", "i am excited",
    "i am thrilled", "great question", "certainly!", "absolutely!", "kindly be informed", "delve",
    "seamless", "robust", "leverage", "comprehensive", "furthermore", "moreover", "in conclusion",
    "it's worth noting", "it is important to note", "cutting-edge", "game-changer", "elevate",
    "streamline", "i hope this helps", "feel free to", "as an ai",
)
SHAPES = (
    ("em dash: use a comma or a full stop", "\u2014"),
    ("markdown heading", r"(?m)^#{1,6} "),
    ("markdown bold", r"\*\*[^*\n]+\*\*"),
    ("emoji", "[\U0001F300-\U0001FAFF\u2705\u2728\u274c]"),
)


def check(text):
    """[(line number, what to change)]"""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        low = line.lower().replace("\u2019", "'")
        found += [(number, f'stock phrase "{p}"') for p in PHRASES
                  if re.search(r"(?<![a-z])" + re.escape(p), low)]
        found += [(number, label) for label, rx in SHAPES if re.search(rx, line)]
    return found


def main(argv):
    if len(argv) != 2 or argv[0] != "check":
        print(__doc__)
        return 2
    if argv[1] == "-":
        text = sys.stdin.buffer.read(200_000).decode("utf-8", errors="replace")
    else:
        text = Path(argv[1]).expanduser().read_text(encoding="utf-8", errors="replace")[:200_000]
    found = check(text)
    for number, what in found:
        print(f"line {number}: {what}")
    print(f"{len(found)} thing(s) to rewrite" if found else "no obvious machine wording; still read it once")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

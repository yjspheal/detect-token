"""False positives on real code.

Usage: python bench/realcode.py DIR [DIR ...]
  e.g. python bench/realcode.py "$(python -c 'import sysconfig; print(sysconfig.get_paths()["stdlib"])')"

Every finding in third-party library code is assumed to be a false positive
(a library has no reason to ship a live key), so findings per line is the
false-positive rate. A random sample is printed to check that by eye.
"""
import os
import random
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import detect_token.scanner as sc

EXTS = (".py", ".js", ".mjs", ".cjs", ".ts", ".txt", ".md", ".json", ".toml", ".cfg", ".ini", ".yaml", ".yml")


def scan_dir(root):
    files = lines = 0
    hits = []
    t = time.perf_counter()
    for d, _, names in os.walk(root):
        for name in names:
            if not name.endswith(EXTS) or name.endswith(".min.js"):
                continue
            path = os.path.join(d, name)
            try:
                if os.path.getsize(path) > 3_000_000:
                    continue
                text = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            files += 1
            lines += text.count("\n") + 1
            src = text.split("\n")
            hits += [(x, src[x.line - 1].strip()) for x in sc.scan(text, allow_ignore=True)]
    print(f"\n== {root}\n{files:,} files, {lines:,} lines, {time.perf_counter() - t:.1f}s: "
          f"{len(hits)} findings (1 per {lines // max(len(hits), 1):,} lines) "
          f"{dict(Counter(x.rule_id for x, _ in hits))}")
    for x, line in random.Random(5).sample(hits, min(10, len(hits))):
        print(f"  {x.rule_id[:12]:12s} | {line[:100]}")


if __name__ == "__main__":
    for root in sys.argv[1:]:
        scan_dir(root)

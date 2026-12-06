"""Find secrets in text and produce a redacted copy."""
import bisect
import math
import re
from collections import Counter
from dataclasses import dataclass

from .rules import RULES

PLACEHOLDERS = ("xxx", "your", "example", "changeme", "placeholder", "dummy", "<", "${", "***",
                "[redacted:")  # our own redact() output must pass a second check


@dataclass
class Finding:
    rule_id: str
    name: str
    line: int
    start: int  # offset in the full text
    end: int
    secret: str

    def masked(self) -> str:
        s = self.secret
        if len(s) <= 8:
            return "*" * len(s)
        return f"{s[:4]}...{s[-2:]}"


def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _looks_like_placeholder(s: str) -> bool:
    low = s.lower()
    return any(p in low for p in PLACEHOLDERS) or len(set(s)) <= 3


# A long random key can contain "xxx" or "your" by chance, so keys that match a
# provider format are only placeholders if the word stands on its own.
_PROVIDER_PLACEHOLDER = re.compile(
    r"x{6,}|[-_.](?:your|example|changeme|placeholder|dummy)(?:[-_.]|$)|example$", re.I)


# Exception comment at the end of a line.
_IGNORE = re.compile(r"(?:#|//|<!--)\s*detect-token:ignore\s*(?:-->)?\s*$")  # detect-token:ignore


# Pasted code often reads a secret instead of containing one:
#   password = getpass.getpass()   token = os.environ["TOKEN"]   key = settings.API_KEY
# Values like that (a call, an index, or a dotted name made of short identifiers)
# are code, not secrets. Long dotted values such as JWTs are still reported.
_CODE_VALUE = re.compile(
    r"[A-Za-z_$][\w$]{0,40}(?:(?:\.|->|::)[A-Za-z_$][\w$]{0,40})*(?:[(\[].*)?[;,)]*")


# Names and words rather than random strings: key_password, Tokenizer,
# SecretManagerServiceClient, invalid-mailbox, MAX_TOKEN_AGE. Random keys almost
# always mix in digits or break this upper/lower pattern.
# Every word after the first must start with a separator or a capital, so the
# regex has one way to split a string and cannot backtrack exponentially.
_WORDY = re.compile(
    r"_*(?:[A-Z]+(?:_[A-Z]+)*|[A-Za-z][a-z]+(?:(?:[-_][A-Za-z]|[A-Z])[a-z]+)*)_*")


def _looks_like_code(value: str) -> bool:
    v = value.lstrip("(`").rstrip(",;:)|`")  # ` for Markdown inline code
    if v.startswith("{"):
        return True  # template or f-string: token={len(self.tokens)}
    if _WORDY.fullmatch(v):
        return True
    if not _CODE_VALUE.fullmatch(v):
        return False
    return any(c in v for c in "([") or any(s in v for s in (".", "->", "::"))


def _overlaps(taken: list[tuple[int, int]], start: int, end: int) -> bool:
    """taken is sorted and non-overlapping, so only the neighbours need checking."""
    i = bisect.bisect_right(taken, (start, float("inf")))
    return (i > 0 and taken[i - 1][1] > start) or (i < len(taken) and taken[i][0] < end)


def scan(text: str, allow_ignore: bool = False) -> list[Finding]:
    """allow_ignore is for files only: pasted text must not be able to disable the check."""
    findings: list[Finding] = []
    taken: list[tuple[int, int]] = []
    newlines = None  # offsets of "\n", built once on the first finding

    for rule in RULES:
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            secret = m.group(rule.group)  # detect-token:ignore
            if _overlaps(taken, start, end):
                continue  # already reported by a more specific rule
            if rule.id == "generic-assignment":
                placeholder = _looks_like_placeholder(secret) or _looks_like_code(secret)
            else:
                placeholder = _PROVIDER_PLACEHOLDER.search(secret) or len(set(secret)) <= 3
            if placeholder:
                continue
            if rule.id == "generic-assignment" and entropy(secret) < 3.0:
                continue  # e.g. PASSWORD=required, TOKEN_TYPE=bearer
            bisect.insort(taken, (start, end))
            if newlines is None:
                newlines = [nl.start() for nl in re.finditer("\n", text)]
            findings.append(Finding(rule.id, rule.name, bisect.bisect_left(newlines, start) + 1,
                                    start, end, secret))

    if allow_ignore:
        lines = text.split("\n")
        findings = [f for f in findings if not _IGNORE.search(lines[f.line - 1])]
    return sorted(findings, key=lambda f: f.start)


def redact(text: str, findings: list[Finding]) -> str:
    out, pos = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        out.append(text[pos:f.start])
        out.append(f"[REDACTED:{f.rule_id}]")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)

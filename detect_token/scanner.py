"""Find secrets in text and produce a redacted copy."""
import bisect
import re
from dataclasses import dataclass

from .rules import RULES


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


# A random value can contain "xxx" or have few distinct digits (PIN 40774744)
# by chance, so a placeholder must be unmistakable: a word standing on its own,
# xxxxxx / **** runs, <...>, ${...}, our own [REDACTED:...] output, or one repeated
# character.
_ASSIGN_PLACEHOLDER = re.compile(
    r"x{6,}|\*{4,}|<[^>]*>|\$\{|\[redacted:"
    r"|(?:^|[-_.])(?:your|example|changeme|placeholder|dummy|redacted)(?:[-_.]|$)", re.I)


def _assignment_placeholder(s: str) -> bool:
    return bool(_ASSIGN_PLACEHOLDER.search(s)) or len(set(s)) == 1


# A long random key can contain "xxx" or "your" by chance, so keys that match a
# provider format are only placeholders if the word stands on its own.
_PROVIDER_PLACEHOLDER = re.compile(
    r"x{6,}|[-_.](?:your|example|changeme|placeholder|dummy)(?:[-_.]|$)|example$", re.I)


# Exception comment at the end of a line.
_IGNORE = re.compile(r"(?:#|//|<!--)\s*detect-token:ignore\s*(?:-->)?\s*$")  # detect-token:ignore


# The assignment rule puts missing a secret ahead of a quiet report: a value is
# skipped only when it is certainly code that *reads* a secret, never because it
# "looks too simple". Short, numeric, hex or all-lowercase values are reported.
_PATH = r"[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)*"
_CALL = re.compile(_PATH + r"[(\[].*")            # getpass.getpass()  os.environ["TOKEN"]
_REF = re.compile(r"\$\{?\w+\}?|%\w+%")            # $DB_PASS  ${TOKEN}  %API_KEY%
_SECRET_WORD = re.compile(r"secret|token|passw|pwd|api_?key|access_?key|cred|auth", re.I)


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _looks_like_code(name: str, value: str) -> bool:
    """name is the left-hand side (DB_PASSWORD), value what follows = or :."""
    v = value.lstrip("(`").rstrip(",;:)|`")  # ` for Markdown inline code
    if v.startswith("{") or _REF.fullmatch(v):
        return True  # template or variable reference: token={len(self.tokens)}
    if _CALL.fullmatch(v):
        return True
    path = re.fullmatch(_PATH, v)
    if path and re.search(r"\.|->|::", v):
        # settings.SECRET_KEY, process.env.API_TOKEN, self._token: the last part names a secret
        return bool(_SECRET_WORD.search(re.split(r"\.|->|::", v)[-1]))
    # key_password = key_password, tokenizer: Tokenizer
    return bool(re.fullmatch(r"\w+", v)) and _norm(v) == _norm(name)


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
                name = re.split(r"\s*[:=]", m.group(0), maxsplit=1)[0]
                placeholder = _assignment_placeholder(secret) or _looks_like_code(name, secret)
            else:
                placeholder = _PROVIDER_PLACEHOLDER.search(secret) or len(set(secret)) <= 3
            if placeholder:
                continue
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

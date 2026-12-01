"""Detection rules for secrets that commonly leak into AI chats and repos.

Key formats change over time; each rule notes what it expects so it is easy
to update when a provider changes its format.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern
    group: int = 0  # which regex group holds the secret itself


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


RULES = [
    # Anthropic must come before OpenAI: both start with "sk-".
    Rule("anthropic-api-key", "Anthropic (Claude) API key",
         _r(r"\bsk-ant-[a-z]+\d{2}-[A-Za-z0-9_\-]{80,}")),
    Rule("openai-api-key", "OpenAI API key",
         _r(r"\bsk-(?!ant-)(?=[A-Za-z0-9_\-]*[A-Z0-9])(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    # Discord bot token: base64(user id) . timestamp . hmac  # detect-token:ignore
    Rule("discord-bot-token", "Discord bot token",
         _r(r"\b[MNO][A-Za-z0-9_\-]{22,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}")),
    Rule("discord-webhook", "Discord webhook URL",
         _r(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,}")),
    # Meta / Instagram Graph API access tokens start with "EAA".
    Rule("meta-access-token", "Meta (Facebook/Instagram) access token",
         # IGQ is observed in Meta's examples, not a documented format.
         _r(r"\b(?:EAA[A-Za-z0-9]{80,}|IGQ[A-Za-z0-9_\-]{80,})")),
    Rule("github-token", "GitHub token",
         # ghs_ is now ghs_APPID_JWT (~520 chars, two dots). Pattern from GitHub:
         # https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header/
         _r(r"\b(?:ghs_[A-Za-z0-9._\-]{36,}|gh[pour]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    Rule("aws-access-key-id", "AWS access key ID",
         _r(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    Rule("google-api-key", "Google API key",
         # AQ. is observed (user reports on Google's forum), not a documented format.
         _r(r"\b(?:AIza[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])|AQ\.[A-Za-z0-9_\-]{35,})")),
    Rule("private-key", "Private key block",
         _r(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    # Generic KEY=value assignments (.env files, logs, config dumps).
    Rule("generic-assignment", "Secret-looking assignment",
         _r(r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY)[A-Z0-9_]*"
            r"\s*[:=]\s*['\"]?([^\s'\"]{8,})"),
         group=1),
]

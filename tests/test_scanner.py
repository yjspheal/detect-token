"""Tests use fake keys built at runtime so this file never contains a real-looking secret."""
import base64
import io
import os
import random
import string
import tempfile
import unittest
from contextlib import redirect_stdout

from detect_token.cli import main
from detect_token.scanner import redact, scan

rnd = random.Random(42)
ALNUM = string.ascii_letters + string.digits


def rand(n, chars=ALNUM):
    return "".join(rnd.choice(chars) for _ in range(n))


FAKES = {
    "anthropic-api-key": "sk-ant-api03-" + rand(95, ALNUM + "-_"),
    "openai-api-key": "sk-proj-" + rand(64),
    "discord-bot-token": "M" + rand(25) + "." + rand(6) + "." + rand(38),
    "discord-webhook": "https://discord.com/api/webhooks/123456789012345678/" + rand(68),
    "meta-access-token": "EAA" + rand(120),
    "github-token": "ghp_" + rand(36),
    "aws-access-key-id": "AKIA" + rand(16, string.ascii_uppercase + string.digits),
    "google-api-key": "AIza" + rand(35),
}


class TestScanner(unittest.TestCase):
    def test_each_provider_is_detected(self):
        for rule_id, key in FAKES.items():
            with self.subTest(rule_id):
                found = scan(f"here is my log\nvalue {key} end\n")
                self.assertEqual([f.rule_id for f in found], [rule_id])
                self.assertEqual(found[0].line, 2)

    def test_anthropic_not_reported_as_openai(self):
        found = scan(FAKES["anthropic-api-key"])
        self.assertEqual([f.rule_id for f in found], ["anthropic-api-key"])

    def test_env_assignment(self):
        found = scan(f"DB_PASSWORD={rand(20)}\nDEBUG=true\n")  # detect-token:ignore
        self.assertEqual([f.rule_id for f in found], ["generic-assignment"])

    def test_known_key_in_assignment_reported_once(self):
        found = scan(f"OPENAI_API_KEY={FAKES['openai-api-key']}")
        self.assertEqual([f.rule_id for f in found], ["openai-api-key"])

    def test_placeholders_ignored(self):
        text = "OPENAI_API_KEY=your-api-key-here\nTOKEN=xxxxxxxxxxxx\nPASSWORD=${DB_PASS}\n"
        self.assertEqual(scan(text), [])

    def test_simple_looking_values_are_still_reported(self):
        # Missing a secret is worse than a false alarm: short, numeric, hex,
        # lowercase or few-distinct-character values are all reported.
        for value in ("bearerbearer", "40774744", "deadbeef1234", "hunter2hunter", "sunshine", "axtgrjqxxxisypt"):
            with self.subTest(value):
                self.assertEqual(len(scan(f"DB_PASSWORD={value}")), 1)

    def test_clean_text(self):
        self.assertEqual(scan("Traceback (most recent call last):\n  File 'x.py', line 3\n"), [])

    def test_github_stateless_installation_token(self):
        key = "ghs_123456_" + ".".join(rand(n, ALNUM + "-_") for n in (36, 260, 170))
        self.assertEqual([f.secret for f in scan(f"log {key} end")], [key])

    def test_discord_token_id_lengths(self):
        for digits in (17, 18, 19, 20):
            user_id = base64.b64encode(("1" + rand(digits - 1, string.digits)).encode()).decode().rstrip("=")
            for tail in ("a", "-"):
                key = f"{user_id}.{rand(6)}.{rand(37)}{tail}"
                with self.subTest(digits=digits, tail=tail):
                    self.assertEqual([f.secret for f in scan(f"log {key} end")], [key])

    def test_google_key_ending_in_dash(self):
        key = "AIza" + rand(34) + "-"
        self.assertEqual([f.secret for f in scan(f"log {key} end")], [key])

    def test_lowercase_words_are_not_openai_keys(self):
        self.assertEqual(scan("sk-fading-circle-container-wrapper sk-some-long-package-name-here"), [])

    def test_other_anthropic_key_types(self):
        for kind in ("api01", "admin01", "oat01"):
            key = f"sk-ant-{kind}-" + rand(95)
            with self.subTest(kind):
                self.assertEqual([f.secret for f in scan(f"log {key} end")], [key])

    def test_observed_google_and_instagram_formats(self):
        for key in ("AQ." + rand(50, ALNUM + "-_"), "IGQ" + rand(120, ALNUM + "-_")):
            with self.subTest(key[:3]):
                self.assertEqual([f.secret for f in scan(f"log {key} end")], [key])

    def test_placeholder_words_inside_random_keys_are_not_ignored(self):
        for word in ("xXx", "Your", "dummy"):
            key = "ghp_" + rand(18) + word + rand(18)
            with self.subTest(word):
                self.assertEqual([f.secret for f in scan(key)], [key])

    def test_provider_shaped_placeholders_ignored(self):
        for key in ("sk-proj-your-api-key-goes-here-123", "ghp_" + "x" * 36, "AKIA" + "IOSFODNN7" + "EXAMPLE"):
            with self.subTest(key):
                self.assertEqual(scan(key), [])

    def test_ignore_comment_only_when_allowed(self):
        line = f"DB_PASSWORD={rand(20)}  # detect-token" + ":ignore\n"  # detect-token:ignore
        self.assertEqual(scan(line, allow_ignore=True), [])
        self.assertEqual(len(scan(line)), 1)  # pasted text cannot switch the check off

    def test_ignore_comment_covers_its_own_line_only(self):
        text = "x = 1  # detect-token" + f":ignore\nDB_PASSWORD={rand(20)}\n"  # detect-token:ignore
        self.assertEqual(len(scan(text, allow_ignore=True)), 1)

    def test_cli_ignores_comment_in_files_but_not_when_redacting(self):
        line = f"DB_PASSWORD={rand(20)}  # detect-token" + ":ignore\n"  # detect-token:ignore
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.env")
            with open(path, "w", encoding="utf-8") as f:
                f.write(line)
            self.assertEqual(main(["-q", path]), 0)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["-q", "-r", path]), 1)
            self.assertIn("[REDACTED:", out.getvalue())

    def test_redact(self):
        key = FAKES["discord-bot-token"]
        text = f"token: {key}\nok"
        out = redact(text, scan(text))
        self.assertNotIn(key, out)
        self.assertIn("[REDACTED:discord-bot-token]", out)
        self.assertTrue(out.endswith("\nok"))

    def test_code_that_reads_a_secret_is_not_reported(self):
        for line in ("password = getpass.getpass()",
                     "secret_key = os.environ['SECRET_KEY']",
                     "token = request.headers.get('Authorization')",
                     'api_key = os.getenv("API_KEY")',
                     "const token = process.env.GITHUB_TOKEN;",
                     "$password = $request->input('password');",
                     "SECRET_KEY = settings.SECRET_KEY"):
            with self.subTest(line):
                self.assertEqual(scan(line), [])

    def test_code_that_only_names_a_secret_is_not_reported(self):
        # shapes found when scanning ~1.1M lines of real library code
        for line in ("self.key_password = key_password",
                     "def parse(tokenizer: Tokenizer) -> MarkerList:",
                     "- `key_password = key_password`, `tokenizer: Tokenizer`",
                     'msg = f"(pos={self.pos}, token={len(self.tokens)})"',
                     "PASSWORD=$DB_PASS",
                     "set API_KEY=%API_KEY%"):
            with self.subTest(line):
                self.assertEqual(scan(line), [])

    def test_words_that_might_be_passwords_are_reported(self):
        # Kept as false alarms on purpose: any of these could be a real password.
        for line in ("token_type = 'invalid-mailbox'",  # detect-token:ignore
                     "self.username, self.password = credentials",  # detect-token:ignore
                     "secret_client: SecretManagerServiceClient,",  # detect-token:ignore
                     "token = settings.DEFAULT_THEME"):  # detect-token:ignore
            with self.subTest(line):
                self.assertEqual(len(scan(line)), 1)

    def test_wordy_check_has_no_slow_backtracking(self):
        import time
        start = time.perf_counter()
        scan("TOKEN=" + "abcdefgh" * 400 + "1")
        self.assertLess(time.perf_counter() - start, 0.5)

    def test_real_values_next_to_code_rules_are_still_reported(self):
        jwt = "eyJ" + rand(33) + "." + "eyJ" + rand(60) + "." + rand(43)
        for line in (f"DB_PASSWORD={rand(20)}", f"TOKEN={jwt}", f"api_key = '{rand(32)}'"):  # detect-token:ignore
            with self.subTest(line[:12]):
                self.assertEqual([f.rule_id for f in scan(line)], ["generic-assignment"])

    def test_line_numbers_with_many_findings(self):
        keys = [FAKES["github-token"][:-4] + rand(4) for _ in range(300)]
        text = "\n".join(f"line {i}: {k}" for i, k in enumerate(keys))
        found = scan(text)
        self.assertEqual([f.line for f in found], list(range(1, 301)))

    def test_redacted_output_passes_a_second_check(self):
        text = f"DISCORD_TOKEN={FAKES['discord-bot-token']}\napi_key = {FAKES['github-token']}\n"
        self.assertEqual(scan(redact(text, scan(text))), [])


if __name__ == "__main__":
    unittest.main()

"""Watch mode with the clipboard and notifications replaced by fakes."""
import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr

from detect_token.watch import Watcher, run, summarize
from detect_token.scanner import scan
from tests.test_scanner import FAKES

DISCORD = FAKES["discord-bot-token"]
GITHUB = FAKES["github-token"]


class FakeClipboard:
    def __init__(self, text=""):
        self.text = text
        self.writes = []

    def read(self):
        return self.text

    def write(self, text):
        self.writes.append(text)
        self.text = text


def make(text="", auto_redact=False):
    clip, sent = FakeClipboard(text), []

    def notifier(msg):
        sent.append(msg)
        return True

    return clip, sent, Watcher(clip.read, clip.write, notifier, auto_redact)


class TestWatch(unittest.TestCase):
    def setUp(self):
        self._err = redirect_stderr(io.StringIO())
        self.err = self._err.__enter__()

    def tearDown(self):
        self._err.__exit__(None, None, None)

    def test_secret_notifies_once(self):
        clip, sent, w = make(f"log line\n{DISCORD}\n")
        w.check()
        self.assertEqual(sent, ["Discord bot token 1개 발견 - 붙여넣기 주의"])
        self.assertEqual(clip.writes, [])  # clipboard untouched by default

    def test_same_content_is_not_reported_again(self):
        clip, sent, w = make(DISCORD)
        for _ in range(5):
            w.check()
        self.assertEqual(len(sent), 1)

    def test_new_copy_of_other_content_is_reported(self):
        clip, sent, w = make(DISCORD)
        w.check()
        clip.text = "clean"
        w.check()
        clip.text = DISCORD  # copied again after something else
        w.check()
        self.assertEqual(len(sent), 2)

    def test_clean_content_does_not_notify(self):
        clip, sent, w = make("just a normal log line\nexit code 0\n")
        w.check()
        clip.text = "something else, still clean"
        w.check()
        self.assertEqual(sent, [])

    def test_auto_redact_writes_redacted_text(self):
        clip, sent, w = make(f"token={DISCORD} done", auto_redact=True)
        w.check()
        self.assertEqual(clip.writes, ["token=[REDACTED:discord-bot-token] done"])
        self.assertEqual(sent, ["Discord bot token 1개 발견 - 클립보드를 가린 내용으로 바꿨음"])
        w.check()  # our own redacted write is not a new alert
        self.assertEqual(len(sent), 1)

    def test_secret_never_reaches_notification_or_log(self):
        clip, sent, w = make(f"{DISCORD}\n{GITHUB}\n{GITHUB[:-1]}A", auto_redact=True)
        w.check()
        output = "".join(sent) + self.err.getvalue()
        for key in (DISCORD, GITHUB):
            self.assertNotIn(key, output)
            self.assertNotIn(key[4:-2], output)  # not even the unmasked middle
        self.assertIn("GitHub", sent[0])

    def test_summary_counts_each_kind(self):
        msg = summarize(scan(f"{GITHUB}\n{GITHUB[:-1]}A\n{DISCORD}"))
        self.assertIn("1개", msg)
        self.assertIn("2개", msg)

    def test_busy_clipboard_is_skipped(self):
        def busy():
            raise subprocess.CalledProcessError(1, "Get-Clipboard")
        sent = []
        w = Watcher(busy, None, lambda m: sent.append(m) or True)
        self.assertEqual(w.check(), 0)
        self.assertEqual(sent, [])

    def test_no_notification_tool_falls_back_to_terminal(self):
        w = Watcher(lambda: DISCORD, None, lambda m: False)
        w.check()
        self.assertIn("붙여넣기 주의", self.err.getvalue())

    def test_counter_unchanged_means_no_read(self):
        clip, sent, _ = make(DISCORD)
        reads, count = [], [7]

        def read():
            reads.append(1)
            return clip.text
        w = Watcher(read, clip.write, lambda m: sent.append(m) or True, counter=lambda: count[0])
        for _ in range(10):
            w.check()
        self.assertEqual((len(reads), len(sent)), (1, 1))
        count[0] += 1  # something copied
        clip.text = "clean"
        w.check()
        self.assertEqual(len(reads), 2)

    def test_busy_clipboard_is_retried_when_counter_unchanged(self):
        from detect_token.native_clipboard import ClipboardBusy
        state = {"busy": True}

        def read():
            if state["busy"]:
                raise ClipboardBusy("in use")
            return DISCORD
        sent = []
        w = Watcher(read, None, lambda m: sent.append(m) or True, counter=lambda: 3)
        w.check()
        state["busy"] = False
        w.check()  # same counter, but the first read failed, so read again
        self.assertEqual(len(sent), 1)

    def test_own_redacted_write_does_not_trigger_a_read(self):
        clip, sent, _ = make(DISCORD)
        count, reads = [1], []

        def write(text):
            clip.write(text)
            count[0] += 1  # the OS bumps the counter on our write too

        def read():
            reads.append(1)
            return clip.text
        w = Watcher(read, write, lambda m: sent.append(m) or True, auto_redact=True,
                    counter=lambda: count[0])
        w.check()
        w.check()
        self.assertEqual((len(reads), len(sent)), (1, 1))

    @unittest.skipUnless(sys.platform == "win32", "Windows API")
    def test_windows_change_counter_is_available(self):
        from detect_token.native_clipboard import change_counter
        counter = change_counter()
        self.assertIsInstance(counter(), int)

    def test_ctrl_c_stops_cleanly(self):
        clip, sent, w = make(DISCORD)

        def sleep(_):
            raise KeyboardInterrupt
        self.assertEqual(run(1.0, watcher=w, sleep=sleep), 0)
        self.assertEqual(len(sent), 1)


if __name__ == "__main__":
    unittest.main()

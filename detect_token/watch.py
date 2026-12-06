"""detect-token watch: warn the moment a secret lands on the clipboard.

Checking by hand only works if you remember to do it. This polls the
clipboard and shows an OS notification as soon as copied text contains a key,
so you notice before pasting it anywhere.

Secret values never reach the notification. It only says which kind of key
and how many. The terminal log shows masked values (first 4 / last 2 chars).
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter

from .cli import NO_WINDOW, read_clipboard, write_clipboard
from .native_clipboard import ClipboardBusy, change_counter
from .scanner import redact, scan

TITLE = "detect-token"


def log(msg: str) -> None:
    # Under pythonw there is no console and sys.stderr is None.
    if sys.stderr is not None:
        print(f"detect-token: {msg}", file=sys.stderr, flush=True)


def summarize(findings, redacted: bool = False) -> str:
    """'Discord bot token 1개 발견 - 붙여넣기 주의'. Kinds and counts only, never values."""
    counts = Counter(f.name for f in findings)
    kinds = ", ".join(f"{name} {n}개" for name, n in counts.items())
    tail = "클립보드를 가린 내용으로 바꿨음" if redacted else "붙여넣기 주의"
    return f"{kinds} 발견 - {tail}"


# --- OS notifications (no extra dependencies) -------------------------------

_WIN_TOAST = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$n = $t.GetElementsByTagName('text')
$n.Item(0).AppendChild($t.CreateTextNode($env:DETECT_TOKEN_TITLE)) | Out-Null
$n.Item(1).AppendChild($t.CreateTextNode($env:DETECT_TOKEN_MSG)) | Out-Null
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($t))
"""


def _run(cmd, env=None) -> bool:
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=15, env=env, creationflags=NO_WINDOW)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _notify_windows(msg: str) -> bool:
    if shutil.which("powershell.exe"):
        # The message goes in through an environment variable, not the script
        # text, so nothing in it can be run as PowerShell code.
        env = dict(os.environ, DETECT_TOKEN_TITLE=TITLE, DETECT_TOKEN_MSG=msg)
        if _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _WIN_TOAST], env=env):
            return True
    try:  # Fallback: a message box, in a thread so watching does not stop.
        import ctypes
        box = ctypes.windll.user32.MessageBoxW
        flags = 0x30 | 0x1000  # MB_ICONWARNING | MB_SYSTEMMODAL
        threading.Thread(target=box, args=(None, msg, TITLE, flags), daemon=True).start()
        return True
    except (ImportError, AttributeError, OSError):
        return False


def notify(msg: str) -> bool:
    """Show an OS notification. Returns False if no notification tool worked."""
    if sys.platform == "darwin" and shutil.which("osascript"):
        # Passed as an argument (argv), so quotes in msg cannot break the script.
        return _run(["osascript", "-e", "on run argv", "-e",
                     f'display notification (item 1 of argv) with title "{TITLE}"',
                     "-e", "end run", msg])
    if sys.platform == "win32":
        return _notify_windows(msg)
    if shutil.which("notify-send"):
        return _run(["notify-send", "-u", "critical", TITLE, msg])
    return False


def alert(msg: str, notifier=notify) -> None:
    if not notifier(msg):
        log(f"\a[경고] {msg}")  # no notification tool: warn in the terminal


# --- watching ----------------------------------------------------------------

def _digest(text: str) -> str:
    # Remember a hash, not the clipboard text, between checks.
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


class Watcher:
    def __init__(self, read=read_clipboard, write=write_clipboard, notifier=notify,
                 auto_redact: bool = False, counter=None):
        """counter: optional function returning the OS clipboard change number.
        With it, the clipboard text is read only after the number changes."""
        self.read, self.write, self.notifier = read, write, notifier
        self.auto_redact = auto_redact
        self.counter = counter
        self.last = None
        self.last_count = None

    def check(self) -> int:
        """Check the clipboard once. Returns how many secrets were found in new content."""
        count = self.counter() if self.counter else None
        if count is not None and count == self.last_count:
            return 0  # nothing copied since last tick: skip the read entirely
        try:
            text = self.read()
        except (ClipboardBusy, subprocess.CalledProcessError):
            return 0  # clipboard busy: last_count unchanged, so retry next tick
        self.last_count = count
        digest = _digest(text)
        if digest == self.last:
            return 0
        self.last = digest

        findings = scan(text)  # never honour ignore comments in copied text
        if not findings:
            return 0
        for f in findings:
            log(f"clipboard:{f.line}: {f.name} ({f.masked()})")

        redacted = False
        if self.auto_redact:
            cleaned = redact(text, findings)
            try:
                self.write(cleaned)
                self.last = _digest(cleaned)  # don't treat our own write as a new copy
                if self.counter:
                    self.last_count = self.counter()
                redacted = True
            except (OSError, RuntimeError, subprocess.CalledProcessError) as e:
                log(f"could not replace the clipboard: {e}")
        alert(summarize(findings, redacted), self.notifier)
        return len(findings)


def run(interval: float = 1.0, auto_redact: bool = False, watcher=None, sleep=time.sleep) -> int:
    w = watcher or Watcher(auto_redact=auto_redact, counter=change_counter())
    mode = ", auto-redact on" if w.auto_redact else ""
    if not w.counter:
        mode += ", reading the full clipboard each time (no OS change counter here)"
    log(f"watching the clipboard every {interval:g}s{mode} (Ctrl+C to stop)")
    try:
        while True:
            w.check()
            sleep(interval)
    except KeyboardInterrupt:
        log("stopped")
        return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="detect-token watch",
                                description="Warn when a secret is copied to the clipboard.")
    p.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    p.add_argument("--auto-redact", action="store_true",
                   help="replace the clipboard with a redacted copy when a secret is found (off by default)")
    a = p.parse_args(argv)
    if a.interval < 0.2:
        p.error("--interval must be at least 0.2")
    try:
        read_clipboard()  # fail early if there is no clipboard tool
    except RuntimeError as e:
        log(str(e))
        return 2
    except (ClipboardBusy, subprocess.CalledProcessError):
        pass
    return run(a.interval, a.auto_redact)

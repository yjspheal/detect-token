"""detect-token: check text for secrets before pasting it into an AI chat.

Usage:
  some_command | detect-token            # check piped output
  detect-token log.txt config.env        # check files
  detect-token --clipboard               # check the clipboard
  detect-token --clipboard --redact      # put a redacted copy back on the clipboard
  detect-token --redact < log.txt        # print a redacted copy
  detect-token watch                     # warn whenever a secret is copied

Exit code: 0 = clean, 1 = secrets found, 2 = error.
"""
import argparse
import shutil
import subprocess
import sys

from .native_clipboard import read_windows
from .scanner import redact, scan

_PASTE = [["pbpaste"], ["wl-paste", "--no-newline"], ["xclip", "-selection", "clipboard", "-o"],
          ["powershell.exe", "-NoProfile", "-Command", "Get-Clipboard"]]
_COPY = [["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"], ["clip.exe"]]

# Under pythonw (no console) each PowerShell call would flash a console window.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _first_available(cmds):
    for c in cmds:
        if shutil.which(c[0]):
            return c
    return None


def read_clipboard() -> str:
    if sys.platform == "win32":
        return read_windows()  # no PowerShell start-up (about 170 ms) per read
    cmd = _first_available(_PASTE)
    if not cmd:
        raise RuntimeError("no clipboard tool found (pbpaste, wl-paste, xclip or PowerShell)")
    return subprocess.run(cmd, capture_output=True, text=True, check=True,
                          creationflags=NO_WINDOW).stdout


def write_clipboard(text: str) -> None:
    cmd = _first_available(_COPY)
    if not cmd:
        raise RuntimeError("no clipboard tool found (pbcopy, wl-copy, xclip or clip.exe)")
    subprocess.run(cmd, input=text, text=True, check=True, creationflags=NO_WINDOW)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["watch"]:  # a file named "watch" can still be checked as ./watch
        from .watch import main as watch_main
        return watch_main(argv[1:])

    p = argparse.ArgumentParser(prog="detect-token", description="Check text for secrets before you paste it.")
    p.add_argument("files", nargs="*", help="files to check (default: stdin)")
    p.add_argument("-c", "--clipboard", action="store_true", help="check the clipboard")
    p.add_argument("-r", "--redact", action="store_true", help="output a redacted copy")
    p.add_argument("-q", "--quiet", action="store_true", help="no report, exit code only")
    a = p.parse_args(argv)

    try:
        if a.clipboard:
            sources = [("clipboard", read_clipboard())]
        elif a.files:
            sources = [(f, open(f, encoding="utf-8", errors="replace").read()) for f in a.files]
        else:
            sources = [("stdin", sys.stdin.read())]
    except (OSError, RuntimeError, subprocess.CalledProcessError) as e:
        print(f"detect-token: {e}", file=sys.stderr)
        return 2

    total = 0
    for name, text in sources:
        # Exceptions never apply to pasted text or to redacted output.
        findings = scan(text, allow_ignore=bool(a.files) and not a.clipboard and not a.redact)
        total += len(findings)
        if not a.quiet:
            for f in findings:
                print(f"{name}:{f.line}: {f.name} ({f.masked()})", file=sys.stderr)
        if a.redact:
            cleaned = redact(text, findings)
            if a.clipboard:
                write_clipboard(cleaned)
                if not a.quiet:
                    print("detect-token: redacted copy is on the clipboard", file=sys.stderr)
            else:
                sys.stdout.write(cleaned)

    if not a.quiet:
        msg = f"{total} secret(s) found - do not paste as is" if total else "no secrets found"
        print(f"detect-token: {msg}", file=sys.stderr)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())

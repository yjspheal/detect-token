"""Cheap clipboard access through OS APIs (ctypes only, no extra packages).

Watch mode checks the clipboard every second. Starting PowerShell to read it
costs about 170 ms each time, while asking the OS for its clipboard change
counter costs well under a microsecond. So watch mode reads the counter every
tick and only reads the text when the counter has moved.

- Windows: GetClipboardSequenceNumber, and the text via the Win32 clipboard API.
- macOS: [NSPasteboard generalPasteboard].changeCount through the Objective-C runtime.
- Linux: no counter reachable from the standard library; watch falls back to reading.
"""
import ctypes
import ctypes.util
import sys
import time


class ClipboardBusy(OSError):
    """Another program has the clipboard open. Try again on the next tick."""


CF_UNICODETEXT = 13


def _win_api():
    from ctypes import wintypes
    u, k = ctypes.windll.user32, ctypes.windll.kernel32
    u.OpenClipboard.argtypes = [wintypes.HWND]
    u.GetClipboardData.argtypes = [wintypes.UINT]
    u.GetClipboardData.restype = ctypes.c_void_p
    k.GlobalLock.argtypes = [ctypes.c_void_p]
    k.GlobalLock.restype = ctypes.c_void_p
    k.GlobalUnlock.argtypes = [ctypes.c_void_p]
    return u, k


def read_windows() -> str:
    u, k = _win_api()
    for _ in range(5):
        if u.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        raise ClipboardBusy("clipboard is in use by another program")
    try:
        if not u.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return ""  # empty, or an image / files
        handle = u.GetClipboardData(CF_UNICODETEXT)
        ptr = k.GlobalLock(handle) if handle else None
        if not ptr:
            return ""
        try:
            text = ctypes.wstring_at(ptr)
        finally:
            k.GlobalUnlock(handle)
    finally:
        u.CloseClipboard()
    return text.replace("\r\n", "\n")  # same newlines as the other readers


def _mac_counter():
    objc = ctypes.cdll.LoadLibrary(ctypes.util.find_library("objc"))
    ctypes.cdll.LoadLibrary("/System/Library/Frameworks/AppKit.framework/AppKit")
    objc.objc_getClass.restype = ctypes.c_void_p
    objc.objc_getClass.argtypes = [ctypes.c_char_p]
    objc.sel_registerName.restype = ctypes.c_void_p
    objc.sel_registerName.argtypes = [ctypes.c_char_p]
    send = objc.objc_msgSend
    send.restype = ctypes.c_void_p
    send.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    board = send(objc.objc_getClass(b"NSPasteboard"), objc.sel_registerName(b"generalPasteboard"))
    if not board:
        raise OSError("no general pasteboard")
    sel = objc.sel_registerName(b"changeCount")
    return lambda: send(board, sel) or 0


def change_counter():
    """A function returning a number that changes whenever the clipboard does,
    or None when this OS offers no cheap way to get one."""
    try:
        if sys.platform == "win32":
            return ctypes.windll.user32.GetClipboardSequenceNumber
        if sys.platform == "darwin":
            return _mac_counter()
    except (OSError, AttributeError, TypeError):
        pass
    return None

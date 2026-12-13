"""Windows DPAPI helpers for machine-bound BASTION agent secrets.

Ciphertext is protected with CRYPTPROTECT_LOCAL_MACHINE and must be stored
in a directory whose ACL grants access only to SYSTEM and Administrators.
This module deliberately has no plaintext fallback.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

ENTROPY = b"BASTION-Agent-Secrets-v1"
CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4


def _crypt(data: bytes, *, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise OSError("Windows DPAPI is available only on Windows.")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    def make_blob(value: bytes):
        buffer = ctypes.create_string_buffer(value, max(1, len(value)))
        blob = DATA_BLOB(len(value), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
        return blob, buffer

    crypt32 = ctypes.WinDLL("Crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("Kernel32", use_last_error=True)
    source, source_buffer = make_blob(data)
    entropy, entropy_buffer = make_blob(ENTROPY)
    output = DATA_BLOB()
    flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE

    if decrypt:
        description = wintypes.LPWSTR()
        function = crypt32.CryptUnprotectData
        function.argtypes = [
            ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
            wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
        ]
        function.restype = wintypes.BOOL
        ok = function(
            ctypes.byref(source), ctypes.byref(description), ctypes.byref(entropy),
            None, None, flags, ctypes.byref(output),
        )
        if description:
            kernel32.LocalFree(description)
    else:
        function = crypt32.CryptProtectData
        function.argtypes = [
            ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
            wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
            ctypes.POINTER(DATA_BLOB),
        ]
        function.restype = wintypes.BOOL
        ok = function(
            ctypes.byref(source), "BASTION protected agent secret",
            ctypes.byref(entropy), None, None, flags, ctypes.byref(output),
        )

    # Keep the input buffers alive until the Win32 call has completed.
    _ = source_buffer, entropy_buffer
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel32.LocalFree(output.pbData)


def protect_bytes(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("DPAPI input must be bytes.")
    return _crypt(data, decrypt=False)


def unprotect_bytes(data: bytes) -> bytes:
    if not isinstance(data, bytes) or not data:
        raise ValueError("Protected DPAPI data is empty or invalid.")
    return _crypt(data, decrypt=True)


def write_protected(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    encrypted = protect_bytes(data)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def read_protected(path: Path) -> bytes:
    return unprotect_bytes(Path(path).read_bytes())


def write_json(path: Path, value: dict) -> None:
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    write_protected(path, payload)


def read_json(path: Path) -> dict:
    value = json.loads(read_protected(path).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Protected agent state must be a JSON object.")
    return value

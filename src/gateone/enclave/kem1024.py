"""Fail-closed Python boundary for the pinned GateOne ML-KEM-1024 native shim.

ML-KEM-1024 is a distinct profile from ML-KEM-768. This adapter never
silently downgrades to another parameter set or downloads/compiles a backend.
"""
from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final


ALGORITHM: Final = "ML-KEM-1024"
PUBLIC_KEY_BYTES: Final = 1568
SECRET_KEY_BYTES: Final = 3168
CIPHERTEXT_BYTES: Final = 1568
SHARED_SECRET_BYTES: Final = 32
KEYPAIR_COINS_BYTES: Final = 64
ENCAPSULATION_COINS_BYTES: Final = 32


@dataclass(frozen=True)
class KEMResult:
    """A KEM operation result. Secret outputs are returned only to the caller."""

    ok: bool
    available: bool
    reason_code: str
    reason: str
    public_key: bytes | None = None
    secret_key: bytes | None = None
    ciphertext: bytes | None = None
    shared_secret: bytes | None = None


class MLKEM1024Backend:
    """Explicit-path loader for the separate GateOne ML-KEM-1024 C ABI."""

    def __init__(self, library_path: str | os.PathLike[str] | None = None) -> None:
        configured = library_path or os.environ.get("GATEONE_MLKEM1024_LIBRARY")
        self._library: ctypes.CDLL | None = None
        self._load_error: str | None = None
        if not configured:
            self._load_error = "GATEONE_MLKEM1024_LIBRARY is not configured."
            return
        path = Path(configured)
        if not path.is_absolute() or not path.is_file():
            self._load_error = "Native library path must be an existing absolute file path."
            return
        try:
            lib = ctypes.CDLL(str(path))
            self._bind(lib)
            self._library = lib
        except (OSError, AttributeError, TypeError) as exc:
            self._load_error = f"Native ML-KEM-1024 shim could not be loaded: {type(exc).__name__}."

    @staticmethod
    def _bind(lib: ctypes.CDLL) -> None:
        byte_ptr = ctypes.POINTER(ctypes.c_ubyte)
        lib.gateone_mlkem1024_keypair.argtypes = [
            byte_ptr, ctypes.c_size_t, byte_ptr, ctypes.c_size_t,
            byte_ptr, ctypes.c_size_t,
        ]
        lib.gateone_mlkem1024_keypair.restype = ctypes.c_int
        lib.gateone_mlkem1024_encapsulate.argtypes = [
            byte_ptr, ctypes.c_size_t, byte_ptr, ctypes.c_size_t,
            byte_ptr, ctypes.c_size_t, byte_ptr, ctypes.c_size_t,
        ]
        lib.gateone_mlkem1024_encapsulate.restype = ctypes.c_int
        lib.gateone_mlkem1024_decapsulate.argtypes = [
            byte_ptr, ctypes.c_size_t, byte_ptr, ctypes.c_size_t,
            byte_ptr, ctypes.c_size_t,
        ]
        lib.gateone_mlkem1024_decapsulate.restype = ctypes.c_int

    @staticmethod
    def _buffer(value: bytes) -> ctypes.Array[ctypes.c_ubyte]:
        return (ctypes.c_ubyte * len(value)).from_buffer_copy(value)

    @staticmethod
    def _output(size: int) -> ctypes.Array[ctypes.c_ubyte]:
        return (ctypes.c_ubyte * size)()

    def _unavailable(self) -> KEMResult:
        return KEMResult(
            False, False, "KEM_BACKEND_UNAVAILABLE",
            self._load_error or "Native ML-KEM-1024 backend is unavailable.",
        )

    @staticmethod
    def _invalid(reason: str) -> KEMResult:
        return KEMResult(False, True, "KEM_INPUT_REJECTED", reason)

    def keypair(self, coins: bytes) -> KEMResult:
        if not isinstance(coins, bytes) or len(coins) != KEYPAIR_COINS_BYTES:
            return self._invalid("Key generation requires exactly 64 bytes of fresh CSPRNG coins.")
        if self._library is None:
            return self._unavailable()
        pk, sk, rnd = self._output(PUBLIC_KEY_BYTES), self._output(SECRET_KEY_BYTES), self._buffer(coins)
        try:
            rc = self._library.gateone_mlkem1024_keypair(
                rnd, len(coins), pk, PUBLIC_KEY_BYTES, sk, SECRET_KEY_BYTES
            )
            if rc != 0:
                return KEMResult(False, True, "KEM_OPERATION_FAILED", f"Native key generation returned {rc}.")
            return KEMResult(True, True, "KEM_KEYPAIR_CREATED", "ML-KEM-1024 keypair generated.",
                             public_key=bytes(pk), secret_key=bytes(sk))
        finally:
            ctypes.memset(rnd, 0, len(coins))

    def encapsulate(self, public_key: bytes, coins: bytes) -> KEMResult:
        if not isinstance(public_key, bytes) or len(public_key) != PUBLIC_KEY_BYTES:
            return self._invalid("ML-KEM-1024 public key must be exactly 1568 bytes.")
        if not isinstance(coins, bytes) or len(coins) != ENCAPSULATION_COINS_BYTES:
            return self._invalid("Encapsulation requires exactly 32 bytes of fresh CSPRNG coins.")
        if self._library is None:
            return self._unavailable()
        pk, rnd = self._buffer(public_key), self._buffer(coins)
        ct, ss = self._output(CIPHERTEXT_BYTES), self._output(SHARED_SECRET_BYTES)
        try:
            rc = self._library.gateone_mlkem1024_encapsulate(
                pk, PUBLIC_KEY_BYTES, rnd, len(coins),
                ct, CIPHERTEXT_BYTES, ss, SHARED_SECRET_BYTES,
            )
            if rc != 0:
                return KEMResult(False, True, "KEM_OPERATION_FAILED", f"Native encapsulation returned {rc}.")
            return KEMResult(True, True, "KEM_ENCAPSULATED", "ML-KEM-1024 encapsulation completed.",
                             ciphertext=bytes(ct), shared_secret=bytes(ss))
        finally:
            ctypes.memset(rnd, 0, len(coins))

    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> KEMResult:
        if not isinstance(ciphertext, bytes) or len(ciphertext) != CIPHERTEXT_BYTES:
            return self._invalid("ML-KEM-1024 ciphertext must be exactly 1568 bytes.")
        if not isinstance(secret_key, bytes) or len(secret_key) != SECRET_KEY_BYTES:
            return self._invalid("ML-KEM-1024 secret key must be exactly 3168 bytes.")
        if self._library is None:
            return self._unavailable()
        ct, sk = self._buffer(ciphertext), self._buffer(secret_key)
        ss = self._output(SHARED_SECRET_BYTES)
        try:
            rc = self._library.gateone_mlkem1024_decapsulate(
                ct, CIPHERTEXT_BYTES, sk, SECRET_KEY_BYTES, ss, SHARED_SECRET_BYTES
            )
            if rc != 0:
                return KEMResult(False, True, "KEM_OPERATION_FAILED", f"Native decapsulation returned {rc}.")
            return KEMResult(True, True, "KEM_DECAPSULATED", "ML-KEM-1024 decapsulation completed.",
                             shared_secret=bytes(ss))
        finally:
            ctypes.memset(sk, 0, len(secret_key))

from __future__ import annotations

from gateone.enclave.kem1024 import (
    ALGORITHM,
    CIPHERTEXT_BYTES,
    ENCAPSULATION_COINS_BYTES,
    KEYPAIR_COINS_BYTES,
    PUBLIC_KEY_BYTES,
    SECRET_KEY_BYTES,
    SHARED_SECRET_BYTES,
    MLKEM1024Backend,
)


def test_mlkem1024_profile_sizes_are_fips203_profile_values():
    assert ALGORITHM == "ML-KEM-1024"
    assert PUBLIC_KEY_BYTES == 1568
    assert SECRET_KEY_BYTES == 3168
    assert CIPHERTEXT_BYTES == 1568
    assert SHARED_SECRET_BYTES == 32
    assert KEYPAIR_COINS_BYTES == 64
    assert ENCAPSULATION_COINS_BYTES == 32


def test_mlkem1024_requires_its_own_explicit_native_library(monkeypatch):
    monkeypatch.delenv("GATEONE_MLKEM1024_LIBRARY", raising=False)
    monkeypatch.setenv("GATEONE_MLKEM_LIBRARY", "/tmp/libgateone_mlkem768.so")

    backend = MLKEM1024Backend()
    result = backend.keypair(b"\x01" * KEYPAIR_COINS_BYTES)

    assert result.ok is False
    assert result.available is False
    assert result.reason_code == "KEM_BACKEND_UNAVAILABLE"
    assert "GATEONE_MLKEM1024_LIBRARY" in result.reason


def test_mlkem1024_rejects_wrong_key_and_ciphertext_sizes():
    backend = MLKEM1024Backend("/tmp/nonexistent-mlkem1024.so")

    assert backend.keypair(b"short").reason_code == "KEM_INPUT_REJECTED"
    assert backend.encapsulate(b"\x00" * 1184, b"\x00" * 32).reason_code == "KEM_INPUT_REJECTED"
    assert backend.decapsulate(b"\x00" * 1088, b"\x00" * 2400).reason_code == "KEM_INPUT_REJECTED"


def test_mlkem1024_does_not_load_relative_library_paths():
    backend = MLKEM1024Backend("libgateone_mlkem1024.so")
    result = backend.keypair(b"\x01" * KEYPAIR_COINS_BYTES)

    assert result.available is False
    assert result.reason_code == "KEM_BACKEND_UNAVAILABLE"
    assert "absolute file path" in result.reason

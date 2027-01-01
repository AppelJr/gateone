from __future__ import annotations

from gateone.enclave.kem import (
    CIPHERTEXT_BYTES,
    ENCAPSULATION_COINS_BYTES,
    KEYPAIR_COINS_BYTES,
    PUBLIC_KEY_BYTES,
    SECRET_KEY_BYTES,
    MLKEM768Backend,
)


def test_backend_unavailable_fails_closed_without_configured_library(monkeypatch) -> None:
    monkeypatch.delenv("GATEONE_MLKEM_LIBRARY", raising=False)
    result = MLKEM768Backend().keypair(b"\x01" * KEYPAIR_COINS_BYTES)
    assert result.ok is False
    assert result.available is False
    assert result.reason_code == "KEM_BACKEND_UNAVAILABLE"
    assert result.secret_key is None


def test_keypair_rejects_wrong_coin_length_before_loading_backend() -> None:
    result = MLKEM768Backend("/nonexistent/native.so").keypair(b"short")
    assert result.ok is False
    assert result.reason_code == "KEM_INPUT_REJECTED"


def test_encapsulation_rejects_wrong_public_key_length() -> None:
    result = MLKEM768Backend("/nonexistent/native.so").encapsulate(
        b"\x00" * (PUBLIC_KEY_BYTES - 1),
        b"\x01" * ENCAPSULATION_COINS_BYTES,
    )
    assert result.reason_code == "KEM_INPUT_REJECTED"


def test_decapsulation_rejects_wrong_ciphertext_and_secret_key_lengths() -> None:
    backend = MLKEM768Backend("/nonexistent/native.so")
    bad_ct = backend.decapsulate(b"short", b"\x00" * SECRET_KEY_BYTES)
    bad_sk = backend.decapsulate(b"\x00" * CIPHERTEXT_BYTES, b"short")
    assert bad_ct.reason_code == "KEM_INPUT_REJECTED"
    assert bad_sk.reason_code == "KEM_INPUT_REJECTED"

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sia.production_trust import ProductionTrustStore


DIGEST = "a" * 128


def _consume(store: ProductionTrustStore, *, audience: str, now: datetime) -> bool:
    return store.consume_authorization_receipt(
        authorization_id="gate-auth-unique-1",
        audience=audience,
        task_id="genesis-envelope-1",
        task_digest=DIGEST,
        expires_at=(now + timedelta(seconds=60)).isoformat(),
        now=now,
    )


def test_receipt_is_consumed_once_per_authorization_and_audience(tmp_path):
    store = ProductionTrustStore(tmp_path / "gateone-trust.sqlite")
    now = datetime.now(timezone.utc)

    assert _consume(store, audience="devassist420", now=now) is True
    assert _consume(store, audience="devassist420", now=now) is False
    assert _consume(store, audience="sovereignty-ai-studio", now=now) is True
    assert store.verify_denial_chain() is True


def test_expired_receipt_cannot_be_consumed(tmp_path):
    store = ProductionTrustStore(tmp_path / "gateone-trust.sqlite")
    now = datetime.now(timezone.utc)

    assert store.consume_authorization_receipt(
        authorization_id="gate-auth-expired",
        audience="devassist420",
        task_id="genesis-envelope-expired",
        task_digest=DIGEST,
        expires_at=(now - timedelta(seconds=1)).isoformat(),
        now=now,
    ) is False

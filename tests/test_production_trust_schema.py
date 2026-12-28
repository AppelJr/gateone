from __future__ import annotations

import base64
import sqlite3
from contextlib import closing
from contextlib import closing

from sia.production_trust import ProductionTrustStore


def test_owner_provisioning_uses_versioned_trust_tables(tmp_path):
    database = tmp_path / "trust.sqlite3"
    store = ProductionTrustStore(database)

    parent = "a" * 128
    store.provision_parent(parent)
    assert store.verify_parent(parent) is True

    public_key_b64 = base64.b64encode(b"\x01" * 2592).decode("ascii")
    store.provision_actor("owner:test", public_key_b64)
    with closing(sqlite3.connect(database)) as db:
        row = db.execute(
            "SELECT enabled FROM actor_keys_v3 WHERE actor=?", ("owner:test",)
        ).fetchone()
    assert row == (1,)

    store.disable_actor("owner:test")
    with closing(sqlite3.connect(database)) as db:
        row = db.execute(
            "SELECT enabled FROM actor_keys_v3 WHERE actor=?", ("owner:test",)
        ).fetchone()
    assert row == (0,)

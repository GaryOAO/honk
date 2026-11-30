"""Independent encoder for the Merlin lease witness used by Linux integration tests."""
import hashlib
import hmac
import secrets
import sqlite3
import struct


def checkpoint_bytes(store, identity, key):
    with sqlite3.connect(store / "names.db") as db:
        first, = db.execute("SELECT first_slot FROM identity WHERE version=1").fetchone()
        rows = db.execute("SELECT slot, sealed FROM leases ORDER BY slot")
        start = struct.pack(">H", first)
        digest = hashlib.sha256(b"HONK-merlin-lease-chain-v1\0" + identity + start).digest()
        count = 0
        for slot, sealed in rows:
            assert slot == first + count
            digest = hashlib.sha256(digest + struct.pack(">HH", slot, len(sealed)) + sealed).digest()
            count += 1
    body = start + struct.pack(">I", count) + digest
    tag = hmac.digest(key, b"HONK-merlin-lease-checkpoint-v1\0" + identity + body, "sha256")
    return body + tag


def provision_witness(store, directory, key):
    identity = b"HONKWIT1" + secrets.token_bytes(32)
    (directory / "identity").write_bytes(identity)
    (directory / "checkpoint").write_bytes(checkpoint_bytes(store, identity, key))
    return identity

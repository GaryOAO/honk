"""Exercise real DNS sockets with a private test ledger and no Internet access."""
import fcntl
import hashlib
import ipaddress
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import secrets
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time


from merlin_lease_fixture import checkpoint_bytes, provision_witness


def query(name, kind=1):
    wire = secrets.token_bytes(2) + bytes.fromhex("01000001000000000000")
    wire += b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    wire += b"\0" + struct.pack("!HH", kind, 1)
    with socket.create_connection(("127.0.0.1", 17962), timeout=5) as client:
        client.sendall(struct.pack("!H", len(wire)) + wire)
        with client.makefile("rb") as reader:
            length = reader.read(2)
            if len(length) != 2:
                raise EOFError("DNS connection closed before the answer")
            data = reader.read(struct.unpack("!H", length)[0])
        assert data[:2] == wire[:2]
        count = int.from_bytes(data[6:8], "big")
        if count:
            assert count == 1 and data[12:len(wire)] == wire[12:]
            size = 4 if kind == 1 else 16
            return str(ipaddress.ip_address(data[-size:]))
        return data[3] & 15


binary = str(Path(sys.argv[1]).resolve())
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
os.umask(0o077)
with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
    root = Path(tmp) / "leases"
    root.mkdir()
    witness = Path(tmp) / "witness"
    witness.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=128k,mode=0700", "tmpfs", witness], check=True)
    cleanup.callback(subprocess.run, ["umount", witness], check=True)
    checkpoint = witness / "checkpoint"
    key = secrets.token_bytes(32)
    (root / "key").write_bytes(key)
    (root / "trusted").write_text("trusted.example\nlocal.trusted.example\n")
    (root / "direct-group").write_text("LocalDirect")
    legacy = root / "legacy"
    legacy.write_bytes(b"+" * 33)
    first = 33 * 256
    with sqlite3.connect(root / "names.db") as db:
        db.executescript("CREATE TABLE identity(version INTEGER PRIMARY KEY,key_sha256 BLOB,first_slot INTEGER); CREATE TABLE leases(slot INTEGER PRIMARY KEY,sealed BLOB);")
        db.execute("INSERT INTO identity VALUES(1,?,?)", (hashlib.sha256(key).digest(), first))
    header = provision_witness(root, witness, key)
    hosts = root / "hosts.txt"
    hosts.write_text("full:protected.example 93.184.216.34 2606:4700::1\n"
                     "full:second.example 1.0.0.1\nfull:third.example 1.1.1.1\nfull:fork.example 8.8.8.8\n"
                     "full:wait.example 8.8.4.4\n"
                     "full:local.trusted.example 192.168.12.3\nfull:trusted.example 93.184.216.36\nfull:sink.example 0.0.0.0\nfull:domestic.example 93.184.216.35\n"
                     "full:private.example 192.168.10.2\n")
    cfg = root / "config.dae"
    cfg.write_text(f"""
global {{
    data_dir: '{root}'
    tproxy_port: 17961
    nfqueue_enable: false
}}
group {{
    LocalDirect {{
        filter: name('direct')
        policy: select
    }}
}}
routing {{
    dip(93.184.216.36/32) -> LocalDirect
    domain(keyword: 'domestic') -> LocalDirect
    fallback: block
}}
dns {{
    use_host: '{hosts}'
    bind: 'tcp+udp://127.0.0.1:17962'
    upstream {{
        denied: 'udp://127.0.0.1:18553' -> direct
    }}
    routing {{
        request {{
            fallback: denied
        }}
    }}
}}
""")
    env = dict(os.environ,HONK_MERLIN_LEASE_DIR=str(root),HONK_MERLIN_LEGACY_LEDGER=str(legacy),
               HONK_MERLIN_LEASE_WITNESS_DIR=str(witness))
    def spawn():
        return subprocess.Popen([binary, "-c", cfg], env=env)
    def start():
        proc=spawn()
        for _ in range(80):
            assert proc.poll() is None, "HONK exited before DNS was ready"
            try:
                if query("trusted.example")=="93.184.216.36":
                    return proc
            except OSError:
                pass
            time.sleep(.1)
        proc.terminate();proc.wait()
        raise TimeoutError("Merlin DNS")
    def denied_start():
        proc = spawn()
        try:
            assert proc.wait(timeout=6) != 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=6)
    def stop(proc):
        proc.terminate()
        proc.wait(timeout=15)
    database = root / "names.db"
    def query_on_full_witness(sender, name):
        """Commit a row to SQLite while the separate checkpoint filesystem is full."""
        previous = checkpoint.read_bytes()
        with sqlite3.connect(database) as db:
            next_slot = db.execute("SELECT MAX(slot) + 1 FROM leases").fetchone()[0]
        with (witness / "filler").open("wb") as filler:
            fs = os.statvfs(witness)
            os.posix_fallocate(filler.fileno(), 0, fs.f_bavail * fs.f_frsize)
        assert os.statvfs(witness).f_bavail == 0
        request = sender.submit(query, name)
        for _ in range(100):
            with sqlite3.connect(database) as db:
                if db.execute("SELECT MAX(slot) FROM leases").fetchone()[0] == next_slot:
                    break
            time.sleep(.02)
        else:
            raise AssertionError("DNS allocation did not reach SQLite COMMIT")
        assert not request.done() and checkpoint.read_bytes() == previous
        return request, next_slot

    del env["HONK_MERLIN_LEASE_WITNESS_DIR"]
    denied_start()
    for overlapping in (root, root / "nested", Path(tmp)):
        overlapping.mkdir(exist_ok=True)
        provision_witness(root, overlapping, key)
        env["HONK_MERLIN_LEASE_WITNESS_DIR"] = str(overlapping)
        denied_start()
    env["HONK_MERLIN_LEASE_WITNESS_DIR"] = str(witness)
    with (witness / "identity").open("rb") as external_lock:
        fcntl.flock(external_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        denied_start()
    proc=start()
    try:
        denied_start()
        assert query("local.trusted.example")=="192.168.12.3"
        ip4=query("protected.example")
        ip6=query("protected.example",28)
        assert ip4==str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("198.19.0.0"))+first))
        assert ip6==str(ipaddress.IPv6Address(int(ipaddress.IPv6Address("fd53:484f:4e4b:1::"))+first))
        assert ipaddress.ip_address(query("domestic.example")) in ipaddress.ip_network("198.19.0.0/16")
        assert query("second.example")!=ip4
        assert checkpoint.read_bytes() == checkpoint_bytes(root, header, key)
        previous = checkpoint.stat()
        assert query("protected.example") == ip4
        assert checkpoint.stat().st_ino == previous.st_ino
        assert checkpoint.stat().st_mtime_ns == previous.st_mtime_ns
        # Recovery without restart: the exact pending checkpoint and reply stay
        # together until freeing a block permits durable publication.
        with ThreadPoolExecutor(max_workers=1) as sender:
            waiting, slot = query_on_full_witness(sender, "wait.example")
            assert query("protected.example") == ip4
            (witness / "filler").unlink()
            expected = str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("198.19.0.0")) + slot))
            assert waiting.result(timeout=4) == expected
            assert query("wait.example") == expected
            assert checkpoint.read_bytes() == checkpoint_bytes(root, header, key)
        assert query("sink.example")==0 and query("private.example")==0
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1",18553))
            upstream.setblocking(False)
            assert query("uncached.example") in (2,5)
            try: upstream.recv(4096)
            except BlockingIOError:pass
            else: raise AssertionError("protected DNS reached direct upstream")
    finally:
        stop(proc)
    older_db = database.read_bytes()
    older_checkpoint = checkpoint.read_bytes()
    # Kill the core between SQLite COMMIT and checkpoint publication.
    pending = witness / "checkpoint.next"
    proc=start()
    with ThreadPoolExecutor(max_workers=1) as sender:
        try:
            assert query("protected.example")==ip4 and query("protected.example",28)==ip6
            interrupted, third_slot = query_on_full_witness(sender, "third.example")
        finally:
            proc.kill()
            proc.wait(timeout=6)
        try:
            interrupted.result(timeout=4)
        except (ConnectionError, EOFError):
            pass
        else:
            raise AssertionError("unpublished lease got a DNS response")
    (witness / "filler").unlink()
    pending.write_bytes(b"interrupted temporary checkpoint")
    proc=start()
    try:
        assert checkpoint.read_bytes() == checkpoint_bytes(root, header, key)
        assert not pending.exists()
        third = query("third.example")
        assert third == str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("198.19.0.0")) + third_slot))
    finally:
        stop(proc)
    db_bytes=database.read_bytes()
    assert b"protected.example" not in db_bytes
    latest = checkpoint.read_bytes()
    database.write_bytes(older_db)
    denied_start()
    assert checkpoint.read_bytes() == latest
    # Construct a valid, same-length branch with authentic AES-GCM ciphertext.
    # The two branches differ only in the name assigned to their final slot.
    fork_witness = Path(tmp) / "fork-witness"
    fork_witness.mkdir()
    (fork_witness / "identity").write_bytes(header)
    (fork_witness / "checkpoint").write_bytes(older_checkpoint)
    env["HONK_MERLIN_LEASE_WITNESS_DIR"] = str(fork_witness)
    proc = start()
    try:
        assert query("fork.example") == third
        same_length_fork = database.read_bytes()
        assert query("third.example") != third
    finally:
        stop(proc)
    env["HONK_MERLIN_LEASE_WITNESS_DIR"] = str(witness)
    denied_start()  # An extra valid suffix cannot hide a divergent published prefix.
    database.write_bytes(same_length_fork)
    denied_start()
    database.write_bytes(db_bytes)
    checkpoint.unlink()
    denied_start()
    checkpoint.write_bytes(latest[:-1] + bytes([latest[-1] ^ 1]))
    denied_start()
    checkpoint.write_bytes(latest)
    (witness / "identity").write_bytes(b"HONKWIT1" + secrets.token_bytes(32))
    denied_start()
    (witness / "identity").write_bytes(header)
    # An irrecoverable I/O error must stop the service instead of leaving a
    # live listener with a permanently dead allocator.
    pending.mkdir()
    proc = start()
    try:
        try:
            assert query("fork.example") == 2
        except (ConnectionError, EOFError):
            pass
        assert proc.wait(timeout=5) != 0
    finally:
        if proc.poll() is None:
            stop(proc)
        pending.rmdir()
    proc = start()
    try:
        assert query("fork.example") != third
        assert checkpoint.read_bytes() == checkpoint_bytes(root, header, key)
    finally:
        stop(proc)
    legacy.write_bytes(b"+" * 34)
    denied_start()
    legacy.write_bytes(b"+" * 33)
    with sqlite3.connect(root/"names.db") as db: db.execute("UPDATE leases SET sealed=zeroblob(length(sealed)) WHERE slot=?", (first,))
    denied_start()
    # A fresh, independent single-slot allocation range stays usable when full.
    with sqlite3.connect(database) as db:
        db.execute("DELETE FROM leases")
        db.execute("UPDATE identity SET first_slot=65534 WHERE version=1")
    header = provision_witness(root, witness, key)
    proc = start()
    try:
        assert query("protected.example") == "198.19.255.254"
        assert query("second.example") == 2
        assert query("protected.example", 28) == "fd53:484f:4e4b:1::fffe"
        assert query("protected.example") == "198.19.255.254"
        assert checkpoint.read_bytes() == checkpoint_bytes(root, header, key)
    finally:
        stop(proc)

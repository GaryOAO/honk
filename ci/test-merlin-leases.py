"""Exercise real DNS sockets with a private test ledger and no Internet access."""
import hashlib
import ipaddress
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time


def query(name, kind=1):
    wire = secrets.token_bytes(2) + bytes.fromhex("01000001000000000000")
    wire += b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    wire += b"\0" + struct.pack("!HH", kind, 1)
    with socket.create_connection(("127.0.0.1", 17962), timeout=5) as client:
        client.sendall(struct.pack("!H", len(wire)) + wire)
        with client.makefile("rb") as reader:
            data = reader.read(struct.unpack("!H", reader.read(2))[0])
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
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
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
    hosts = root / "hosts.txt"
    hosts.write_text("full:protected.example 93.184.216.34 2606:4700::1\n"
                     "full:second.example 1.0.0.1\nfull:third.example 1.1.1.1\n"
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
    env = dict(os.environ,HONK_MERLIN_LEASE_DIR=str(root),HONK_MERLIN_LEGACY_LEDGER=str(legacy))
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
        with spawn() as proc:
            assert proc.wait(timeout=6)!=0
    def stop(proc):
        proc.terminate()
        proc.wait(timeout=15)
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
    proc=start()
    try:
        assert query("protected.example")==ip4 and query("protected.example",28)==ip6
        assert query("third.example") not in (ip4,query("second.example"))
    finally:stop(proc)
    db_bytes=(root/"names.db").read_bytes()
    assert b"protected.example" not in db_bytes
    legacy.write_bytes(b"+" * 34)
    denied_start()
    legacy.write_bytes(b"+" * 33)
    with sqlite3.connect(root/"names.db") as db: db.execute("UPDATE leases SET sealed=zeroblob(length(sealed)) WHERE slot=?", (first,))
    denied_start()

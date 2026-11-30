"""Run in a disposable netns, with two separate LAN clients and an offline WAN echo server."""
import contextlib
import hashlib
import ipaddress
import os
import sqlite3
import struct
import http.client
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from merlin_lease_fixture import provision_witness

binary = str(Path(sys.argv[1]).resolve())
port = 17443
wan4, wan6 = "93.184.216.34", "2606:4700::1234"
names = ["honk-lan1", "honk-lan2", "honk-wan"]


def run(*argv):
    subprocess.run(list(map(str, argv)), check=True)


def ip(*args):
    run("ip", *args)


def ns(name, *args):
    return ["ip", "netns", "exec", name, *map(str, args)]


def api(path, data=None):
    conn = http.client.HTTPConnection("127.0.0.1", 19527, timeout=2)
    try:
        conn.request("GET" if data is None else "PUT", "/api/v1/" + path,
                     body=json.dumps(data) if data else None,
                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        assert response.status == 200, response.status
        return json.loads(response.read())
    finally:
        conn.close()


echo = """
import socket, selectors, sys
sel = selectors.DefaultSelector()
for family, ip in [(socket.AF_INET, sys.argv[1]), (socket.AF_INET6, sys.argv[2])]:
    for mode in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s=socket.socket(family, mode); s.bind((ip,int(sys.argv[3])))
        if mode==socket.SOCK_STREAM: s.listen()
        sel.register(s,selectors.EVENT_READ,mode)
print('ready',flush=True)
while True:
    for key,mask in sel.select():
        s=key.fileobj
        if key.data==socket.SOCK_DGRAM:
            data,peer=s.recvfrom(65535); s.sendto(data,peer)
        else:
            c,_=s.accept()
            with c: c.sendall(c.recv(8192))
"""
client = """
import socket, sys, secrets
addr, port, allowed = sys.argv[1], int(sys.argv[2]), sys.argv[3]=='True'
for mode in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET,mode) as s:
        s.settimeout(4)
        nonce=secrets.token_bytes(42)
        try:
            s.connect((addr,port)); s.sendall(nonce); echo=s.recv(4096)
        except OSError:
            if allowed: raise
            continue
        assert (echo==nonce) if allowed else (echo==b''), (addr,mode,allowed,len(echo))
        if allowed and mode==socket.SOCK_DGRAM:
            for _ in range(4):
                nonce=secrets.token_bytes(42)
                s.sendall(nonce)
                assert s.recv(4096)==nonce

"""

with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
    ip("link", "set", "lo", "up")
    token = secrets.token_hex(32)
    for index, name in enumerate(names, start=1):
        ip("netns", "add", name)
        cleanup.callback(lambda n=name: run("ip", "netns", "del", n))
        iface = "v" + str(index)
        ip("link", "add", iface, "type", "veth", "peer", "name", "peer", "netns", name)
        ip("link", "set", iface, "up")
        ip("-n", name, "link", "set", "lo", "up")
        ip("-n", name, "link", "set", "peer", "up")
        ip("addr", "add", f"10.99.{index}.1/24", "dev", iface)
        ip("-6", "addr", "add", f"fd70:{index}::1/64", "dev", iface, "nodad")
        ip("-n", name, "addr", "add", f"10.99.{index}.2/24", "dev", "peer")
        ip("-n", name, "-6", "addr", "add", f"fd70:{index}::2/64", "dev", "peer", "nodad")
        ip("-n", name, "route", "add", "default", "via", f"10.99.{index}.1")
        ip("-n", name, "-6", "route", "add", "default", "via", f"fd70:{index}::1")
    ip("-n", names[-1], "addr", "add", wan4 + "/32", "dev", "lo")
    ip("-n", names[-1], "-6", "addr", "add", wan6 + "/128", "dev", "lo", "nodad")
    ip("route", "add", wan4, "via", "10.99.3.2")
    ip("-6", "route", "add", wan6, "via", "fd70:3::2")
    for family, fw, loop in [("-4", "iptables", "127.0.0.1"), ("-6", "ip6tables", "::1")]:
        ip(family, "rule", "add", "fwmark", "0x391", "lookup", "191")
        ip(family, "route", "add", "local", "default", "dev", "lo", "table", "191")
        for iface in ["v1", "v2"]:
            run(fw, "-I", "FORWARD", "-i", iface, "-j", "DROP")
            for proto in ["tcp", "udp"]:
                run(fw, "-t", "mangle", "-A", "PREROUTING", "-i", iface, "-p", proto,
                    "--dport", port, "-j", "TPROXY", "--on-ip", loop, "--on-port", "17961",
                    "--tproxy-mark", "0x391/0xffffffff")
    server = subprocess.Popen(ns(names[-1], sys.executable, "-c", echo, wan4, wan6, port),
                              stdout=subprocess.PIPE, text=True)
    cleanup.callback(server.wait)
    cleanup.callback(server.terminate)
    assert server.stdout.readline().strip() == "ready"
    os.umask(0o077)
    store = Path(tmp, "leases")
    store.mkdir(mode=0o700)
    key = secrets.token_bytes(32)
    (store / "key").write_bytes(key)
    (store / "trusted").write_text("")
    (store / "direct-group").write_text("Test")
    with sqlite3.connect(store / "names.db") as db:
        db.executescript("CREATE TABLE identity(version INTEGER PRIMARY KEY,key_sha256 BLOB,first_slot INTEGER); CREATE TABLE leases(slot INTEGER PRIMARY KEY,sealed BLOB);")
        db.execute("INSERT INTO identity VALUES(1,?,8192)", (hashlib.sha256(key).digest(),))
    witness = Path(tmp, "witness")
    witness.mkdir(mode=0o700)
    provision_witness(store, witness, key)
    hosts = Path(tmp, "hosts.txt")
    hosts.write_text(f"full:leased.example {wan4} {wan6}\nfull:denied.example {wan4} {wan6}\n")
    def lookup(name, kind):
        q = secrets.token_bytes(2) + bytes.fromhex("01000001000000000000")
        q += b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH",kind,1)
        with socket.create_connection(("127.0.0.1",17962), timeout=5) as sock:
            sock.sendall(struct.pack("!H",len(q))+q)
            with sock.makefile("rb") as r:
                wire=r.read(struct.unpack("!H",r.read(2))[0])
        assert wire[:2] == q[:2] and wire[3]&15 == 0 and int.from_bytes(wire[6:8],"big")==1
        address=ipaddress.ip_address(wire[-(4 if kind==1 else 16):])
        assert address in ipaddress.ip_network("198.19.0.0/16" if kind==1 else "fd53:484f:4e4b:1::/112")
        return str(address)
    cfg = Path(tmp, "config.dae")
    cfg.write_text(f"""
global {{
    data_dir: '{tmp}'
    tproxy_port: 17961
    nfqueue_enable: false
    dial_mode: ip
}}
group {{
    Test {{
        filter: name('direct')
        filter: name('block')
        default: 'direct'
        policy: select
    }}
}}
routing {{
    dip(198.19.0.0/16, fd53:484f:4e4b:1::/112) -> block
    domain(full: 'denied.example') && dip({wan4}/32, {wan6}/128) -> block
    domain(keyword: 'leased') -> Test
    fallback: Test
}}
dns {{
    bind: 'tcp+udp://127.0.0.1:17962'
    use_host: '{hosts}'
}}
experimental {{
    native_api {{
        enabled: true
        listen: '127.0.0.1:19527'
        secret: '{token}'
    }}
}}
""")
    engine = subprocess.Popen([binary, "-c", str(cfg)], cwd=tmp, env=dict(os.environ,
                              HONK_MERLIN_LEASE_DIR=str(store), HONK_MERLIN_LEASE_WITNESS_DIR=str(witness)))
    cleanup.callback(engine.wait)
    cleanup.callback(engine.terminate)
    for _ in range(120):
        assert engine.poll() is None
        try:
            if api("runtime")["lifecycle"]["state"] == "running":
                break
        except OSError:
            pass
        time.sleep(.1)
    else:
        raise TimeoutError("HONK startup")
    gid = next(g["id"] for g in api("groups") if g["name"] == "Test")
    members = {m["name"]: m["id"] for m in api("groups/" + gid)["members"]}
    leases = [lookup("leased.example", k) for k in (1,28)]
    for k in (1,28):
        run(*ns(names[0], sys.executable, "-c", client, lookup("denied.example",k), port, False))
    for selected in ["direct", "block", "direct"]:
        api("groups/" + gid + "/selection", {"member_id": members[selected], "network": "both"})
        for address in (wan4, wan6, *leases):
            clients = [subprocess.Popen(ns(n, sys.executable, "-c", client, address, port,
                                            selected == "direct")) for n in names[:2]]
            assert [p.wait(timeout=14) for p in clients] == [0, 0], (selected, address)
    engine.terminate()
    engine.wait(timeout=20)
    for address in [wan4, wan6]:
        run(*ns(names[0], sys.executable, "-c", client, address, port, False))
    print("Dual-stack transparent TCP/UDP, original source replies, selector, and stopped-core isolation passed.")

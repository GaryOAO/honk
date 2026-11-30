"""Use real dashboard assets, native authentication and sockets in a private netns."""
import http.client
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import struct
import threading
import tarfile
import tempfile
import time
from pathlib import Path

binary, assets = map(os.path.abspath, sys.argv[1:])
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    ui = root / "ui"
    with tarfile.open(assets) as tar:
        tar.extractall(ui, filter="data")
    secret = secrets.token_hex(32)
    config = root / "config.dae"
    config.write_text(f"""
global {{
    data_dir: '{root}'
    tproxy_port: 17961
    nfqueue_enable: false
}}
routing {{
    fallback: block
}}
dns {{
    bind: 'tcp+udp://127.0.0.1:17962'
    upstream {{
        local: 'udp://127.0.0.1:18553' -> direct
    }}
    routing {{
        request {{
            fallback: local
        }}
    }}
}}
experimental {{
    native_api {{
        enabled: true
        listen: '127.0.0.1:19527'
        secret: '{secret}'
        ui: '{ui}'
    }}
}}
""")
    def get(path, auth=False):
        c = http.client.HTTPConnection("127.0.0.1", 19527, timeout=3)
        try:
            c.request("GET", path, headers={"Authorization": "Bearer " + secret} if auth else {})
            response = c.getresponse()
            return response.status, response.read()
        finally:
            c.close()
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.bind(("127.0.0.1", 18553))
    def answer():
        while True:
            query, peer = upstream.recvfrom(4096)
            end = query.index(0, 12) + 5
            reply = query[:2] + bytes.fromhex("81800001000100000000") + query[12:end]
            upstream.sendto(reply + bytes.fromhex("c00c000100010000001e0004c0000201"), peer)
    threading.Thread(target=answer, daemon=True).start()
    def query_dns(tcp):
        q = bytes.fromhex("283a01000001000000000000") + b"\x05probe\x07example\0\0\1\0\1"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as c:
            c.settimeout(5)
            c.connect(("127.0.0.1", 17962))
            c.sendall(struct.pack("!H", len(q)) + q if tcp else q)
            if tcp:
                with c.makefile("rb") as data:
                    response = data.read(struct.unpack("!H", data.read(2))[0])
            else:
                response = c.recv(2048)
            assert response[:2] == q[:2] and response[3] & 15 == 0
            assert bytes.fromhex("c0000201") in response[len(q):]
    def check():
        assert get("/ui/") == (200, (ui / "index.html").read_bytes())
        assert get("/api/v1/groups")[0] == 401
        code, body = get("/api/v1/version", True)
        assert code == 200 and json.loads(body)["engine"]["name"] == "honk"
        assert get("/api/v1/groups", True)[0] == 200
        for family, addr in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
            for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(family, typ) as port:
                    port.bind((addr, 17961))
        query_dns(True)
        query_dns(False)
        runtime = json.loads(get("/api/v1/runtime", True)[1])
        assert runtime["lifecycle"]["state"] == "running"
        return runtime["generation"]["active_id"]
    with subprocess.Popen([binary, "-c", config], cwd=root) as proc:
        try:
            for _ in range(100):
                assert proc.poll() is None, "native daemon exited"
                try:
                    if get("/api/v1/version", True)[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(.1)
            generation = check()
            config.write_text(config.read_text().replace("fallback: block", "dport(12345) -> block\n    fallback: block"))
            proc.send_signal(signal.SIGHUP)
            for _ in range(80):
                time.sleep(.1)
                if json.loads(get("/api/v1/runtime", True)[1])["generation"]["active_id"] != generation:
                    break
            assert check() != generation
        finally:
            proc.terminate()
            proc.wait(timeout=20)

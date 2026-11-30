"""Use real dashboard assets, native authentication and sockets in a private netns."""
import http.client
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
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
        local: 'udp://127.0.0.1:18553'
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
        with socket.create_connection(("127.0.0.1", 17962), timeout=3):
            pass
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
            check()
            proc.send_signal(signal.SIGHUP)
            time.sleep(.5)
            check()
        finally:
            proc.terminate()
            proc.wait(timeout=20)

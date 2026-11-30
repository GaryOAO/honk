"""Run in a fresh Linux network namespace as root. No external sockets are used."""
import asyncio
import importlib.util
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


def run(*args):
    subprocess.run(args, check=True)


spec = importlib.util.spec_from_file_location("socks_fixture", Path(__file__).with_name("test-merlin.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


async def test(binary):
    run("ip", "link", "set", "lo", "up")
    run("ip", "addr", "add", "1.1.1.1/32", "dev", "lo")
    observed = []

    async def upstream(reader, writer):
        observed.append(await fixture.handshake(reader, writer))
        writer.write(b"\x05\x00\x00" + fixture.address(1234))
        await writer.drain()
        writer.write(await reader.readexactly(4))
        await writer.drain()
        writer.close()

    async with await asyncio.start_server(upstream, "127.0.0.1", 0) as server:
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "local.yaml"
            file.write_text("proxies:\n  - {name: test, type: socks5, server: 127.0.0.1, port: "
                            + str(server.sockets[0].getsockname()[1]) + "}\n")
            proc = await asyncio.create_subprocess_exec(binary, "merlin", "--source", str(file),
                "--node-index", "0", "--port", "0", "--redirect-target", "1.1.1.1:443",
                stderr=asyncio.subprocess.PIPE)
            try:
                port = int((await proc.stderr.readline()).decode().split("127.0.0.1:")[1].split()[0])
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                assert await reader.read() == b""
                writer.close()
                assert not observed
                run("iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-d", "1.1.1.1/32",
                    "--dport", "443", "-j", "REDIRECT", "--to-ports", str(port))
                reader, writer = await asyncio.open_connection("1.1.1.1", 443, family=socket.AF_INET,
                                                               local_addr=("127.0.0.1", 0))
                writer.write(b"honk")
                await writer.drain()
                assert await reader.readexactly(4) == b"honk"
                assert observed == [(1, "1.1.1.1", 443)]
                writer.close()
                await writer.wait_closed()
            finally:
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(test(sys.argv[1]), 20))

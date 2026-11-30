"""Exercise fork-only DNS and original-address recovery inside an empty Linux netns."""
import asyncio
import contextlib
import importlib.util
import ipaddress
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("socks_fixture", Path(__file__).with_name("test-merlin.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def query(name, kind):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!6H", 2255, 256, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", kind, 1)


async def dns(port, name, kind=1, tcp=False):
    q = query(name, kind)
    if tcp:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(struct.pack("!H", len(q)) + q)
        length = int.from_bytes(await r.readexactly(2), "big")
        result = await r.readexactly(length)
        w.close()
    else:
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            await loop.sock_sendto(sock, q, ("127.0.0.1", port))
            result, _ = await loop.sock_recvfrom(sock, 4096)
    assert result[:2] == q[:2] and result[2] & 128 and result[12:len(q)] == q[12:]
    code = result[3] & 15
    if result[6:8] == b"\x00\x00":
        return code, None
    return code, ipaddress.ip_address(result[-{1: 4, 28: 16}[kind]:])


def addr(ip, port):
    return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack("!H", port)


async def check(binary, tmp):
    names = []

    async def upstream(r, w):
        cmd, name, port = await fixture.handshake(r, w)
        names.append((cmd, name, port))
        if cmd == 3:
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                fixture.EchoUDP, local_addr=("127.0.0.1", 0))
            try:
                w.write(b"\x05\x00\x00" + fixture.address(transport.get_extra_info("sockname")[1]))
                await w.drain()
                await r.read()
            finally:
                transport.close()
        else:
            w.write(b"\x05\x00\x00" + fixture.address(1234))
            await w.drain()
            w.write(await r.readexactly(4))
        w.close()

    async with await asyncio.start_server(upstream, "127.0.0.1", 0) as server:
        directory = Path(tmp)
        (directory / "ledger").touch(mode=0o600)
        source = directory / "fixture.yaml"
        source.write_text("proxies:\n  - {name: test, type: socks5, udp: true, server: 127.0.0.1, port: "
                          + str(server.sockets[0].getsockname()[1]) + "}\n")

        @contextlib.asynccontextmanager
        async def listener(*extra, ledger="ledger"):
            proc = await asyncio.create_subprocess_exec(binary, "merlin", "--source", str(source),
                "--node-index", "0", "--port", "0", "--fakeip-dns-port", "18753",
                "--fakeip-ledger", str(directory / ledger), "--direct-name","trusted.example",
                "--direct-doh","1.1.1.1",*extra, stderr=asyncio.subprocess.PIPE)
            try:
                line = (await proc.stderr.readline()).decode()
                assert "127.0.0.1:" in line, line
                yield int(line.split("127.0.0.1:")[1].split()[0])
            finally:
                if proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError):
                        proc.terminate()
                await proc.wait()

        async with listener() as port:
            _, ip = await dns(18753, "Protected.Example")
            assert str(ip) == "198.19.0.1"
            assert await dns(18753,"protected.example",tcp=True) == (0, ip)
            _, v6 = await dns(18753,"protected.example",28,True)
            assert str(v6) == "fd53:484f:4e4b::1"
            assert await dns(18753,"protected.example",65) == (0, None)
            assert await dns(18753,"printer.home.arpa") == (5, None)
            assert await dns(18753,"trusted.example") == (2, None)  # no WAN in netns
            assert (await dns(18753,"untrusted.example"))[1] != ip
            for address in (ip, v6):
                r, w, _ = await fixture.request(port,1,addr(address,443))
                w.write(b"honk")
                assert await r.readexactly(4) == b"honk"
                w.close()
                assert names[-1] == (1,"protected.example",443)
            reader, writer, bound = await fixture.request(port, 3, fixture.address(0))
            loop = asyncio.get_running_loop()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setblocking(False)
                for address in (ip, v6):
                    packet = b"\0\0\0" + addr(address, 5301) + b"payload"
                    await loop.sock_sendto(sock, packet, ("127.0.0.1", bound))
                    assert (await loop.sock_recvfrom(sock,4096))[0] == packet
                    text = str(address).encode("ascii")
                    wire = bytes([3, len(text)]) + text + struct.pack("!H", 5301)
                    await loop.sock_sendto(sock, b"\0\0\0" + wire + b"payload", ("127.0.0.1", bound))
                    assert (await loop.sock_recvfrom(sock, 4096))[0] == packet
            writer.close()
        async with listener() as port:
            assert (await dns(18753,"fresh.example"))[1] != ip
            before = list(names)
            for stale in (ip, v6, ipaddress.ip_address("198.18.1.2")):
                r,w = await asyncio.open_connection("127.0.0.1",port)
                w.write(b"\x05\x01\0")
                assert await r.readexactly(2) == b"\x05\0"
                w.write(b"\x05\x01\0"+addr(stale,443))
                assert (await r.readexactly(2))[1] != 0
                w.close()
            assert before == names
        assert (directory/"ledger").read_bytes() == b"++"

        for version, peer, target in [(4, "127.0.0.1", "198.19.0.1"), (6, "::1", "fd53:484f:4e4b::1")]:
            family = socket.AF_INET if version == 4 else socket.AF_INET6
            subnet = f"{target}/{32 if version == 4 else 128}"
            subprocess.run(["ip", "addr", "add", subnet, "dev", "lo"], check=True)
            ledger = f"pinned{version}"
            (directory / ledger).touch(mode=0o600)
            fmt = lambda ip, port: f"[{ip}]:{port}" if version == 6 else f"{ip}:{port}"
            async with listener("--pinned-target", fmt(target, 8801), "--pinned-peer", fmt(peer, 23881), ledger=ledger):
                _, ip = await dns(18753, "pinned.example", 1 if version == 4 else 28)
                assert str(ip) == target
                r, w = await asyncio.open_connection(target, 8801, local_addr=(peer, 23881))
                w.write(b"honk")
                assert await r.readexactly(4) == b"honk" and names[-1] == (1, "pinned.example", 8801)
                w.close()
                await w.wait_closed()
                with socket.socket(family, socket.SOCK_DGRAM) as sock:
                    sock.setblocking(False)
                    sock.bind((peer, 23881))
                    for payload in (b"first", b"second"):
                        await loop.sock_sendto(sock, payload, (target, 8801))
                        data, src = await loop.sock_recvfrom(sock, 256)
                        assert data == payload and src[:2] == (target, 8801)
                assert (await dns(18753, "pinned.example", 1 if version == 4 else 28))[1] == ip

        for ledger, contents in (("corrupt", b"broken"), ("exhausted", b"+" * 256)):
            (directory / ledger).touch(mode=0o600)
            (directory / ledger).write_bytes(contents)
        try:
            async with listener(ledger="corrupt"):
                raise RuntimeError("accepted corrupt ledger")
        except AssertionError as err:
            assert "invalid allocation ledger" in str(err)
        async with listener(ledger="exhausted"):
            assert await dns(18753, "full.example") == (2, None)
            try:
                async with listener(ledger="exhausted"):
                    raise RuntimeError("accepted shared ledger")
            except AssertionError as err:
                assert "lock Merlin allocation ledger" in str(err)


if __name__ == "__main__":
    subprocess.run(["ip","link","set","lo","up"],check=True)
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(asyncio.wait_for(check(sys.argv[1],tmp),40))
    print("Merlin dual-stack synthetic DNS, TCP/UDP inverse mapping and restart isolation passed")

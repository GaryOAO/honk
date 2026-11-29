"""Offline, end-to-end SOCKS5 smoke test for the RT-AX86U build."""
import asyncio
import contextlib
import ipaddress
import socket
import struct
import sys
import tempfile
from pathlib import Path


def address(port):
    return b"\x01\x7f\x00\x00\x01" + struct.pack("!H", port)


async def handshake(reader, writer):
    assert await reader.readexactly(1) == b"\x05"
    count = (await reader.readexactly(1))[0]
    assert 0 in await reader.readexactly(count)
    writer.write(b"\x05\x00")
    await writer.drain()
    version, cmd, reserved, kind = await reader.readexactly(4)
    assert (version, reserved) == (5, 0)
    if kind == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
    else:
        host = str(ipaddress.ip_address(await reader.readexactly({1: 4, 4: 16}[kind])))
    port = int.from_bytes(await reader.readexactly(2), "big")
    return cmd, host, port


class EchoUDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        self.transport.sendto(data, peer)


async def peer(reader, writer):
    udp = None
    try:
        cmd, host, _port = await handshake(reader, writer)
        if cmd == 1:
            assert host == "canary.invalid"
            writer.write(b"\x05\x00\x00" + address(1234))
            await writer.drain()
            payload = await reader.read()
            writer.write(payload)
        elif cmd == 3:
            udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                EchoUDP, local_addr=("127.0.0.1", 0))
            writer.write(b"\x05\x00\x00" + address(udp.get_extra_info("sockname")[1]))
            await writer.drain()
            await reader.read()
    finally:
        if udp:
            udp.close()
        writer.close()


async def request(port, cmd, target):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"\x05\x01\x00")
    assert await r.readexactly(2) == b"\x05\x00"
    w.write(bytes([5, cmd, 0]) + target)
    assert await r.readexactly(4) == b"\x05\x00\x00\x01"
    bound = await r.readexactly(6)
    return r, w, int.from_bytes(bound[-2:], "big")


async def test(binary):
    loop = asyncio.get_running_loop()
    async with await asyncio.start_server(peer, "127.0.0.1", 0) as server:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fixture.yaml"
            p.write_text("proxies:\n  - {name: local, type: socks5, server: 127.0.0.1, port: "
                         + str(server.sockets[0].getsockname()[1]) + ", udp: true}\n")
            proc = await asyncio.create_subprocess_exec(binary, "merlin", "--source", str(p),
                    "--node-index", "0", "--port", "0", stderr=asyncio.subprocess.PIPE)
            try:
                startup = (await proc.stderr.readline()).decode()
                port = int(startup.split("127.0.0.1:")[1].split()[0])
                host = b"canary.invalid"
                reader, writer, _ = await request(port, 1, b"\x03" + bytes([len(host)]) + host + b"\x01\xbb")
                writer.write(b"router half-close")
                writer.write_eof()
                assert await reader.read() == b"router half-close"
                writer.close()
                reader, writer, udp_port = await request(port, 3, address(0))
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.setblocking(False)
                    sock.bind(("127.0.0.1", 0))
                    for target in (5301, 5302, 5301):
                        packet = b"\0\0\0" + address(target) + b"router datagram"
                        await loop.sock_sendto(sock, packet, ("127.0.0.1", udp_port))
                        reply, _ = await loop.sock_recvfrom(sock, 4096)
                        assert packet == reply
                writer.close()
                await writer.wait_closed()
            finally:
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()
    print("Merlin TCP payload, remote hostname, half-close and UDP replies passed")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(test(sys.argv[1]), 30))

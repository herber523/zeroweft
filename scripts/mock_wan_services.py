#!/usr/bin/env python3
"""Offline mock WAN services for ZeroWeft's 5-netns NAT matrix test.

Uses only the Python 3 standard library (zero external dependencies):
1. Minimal RFC 5389 STUN Binding responder returning XOR-MAPPED-ADDRESS.
2. Minimal RFC 6455 WebSocket mock Nostr relay supporting EVENT/REQ/EOSE/OK/CLOSE.
"""

import argparse
import asyncio
import base64
import hashlib
import json
import socket
import struct
from typing import Dict, List, Set

STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
ATTR_XOR_MAPPED_ADDRESS = 0x0020
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def build_stun_binding_response(tx_id: bytes, ip: str, port: int) -> bytes:
    octets = socket.inet_pton(socket.AF_INET, ip)
    x_port = port ^ (STUN_MAGIC_COOKIE >> 16)
    cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)
    x_addr = bytes(a ^ b for a, b in zip(octets, cookie_bytes))
    attr_val = struct.pack("!BBH4s", 0x00, 0x01, x_port, x_addr)
    attr = struct.pack("!HH", ATTR_XOR_MAPPED_ADDRESS, len(attr_val)) + attr_val
    hdr = struct.pack("!HHI12s", STUN_BINDING_RESPONSE, len(attr), STUN_MAGIC_COOKIE, tx_id)
    return hdr + attr


class StunProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        if len(data) < 20:
            return
        msg_type, _msg_len, cookie = struct.unpack("!HHI", data[:8])
        if msg_type != STUN_BINDING_REQUEST or cookie != STUN_MAGIC_COOKIE:
            return
        tx_id = data[8:20]
        resp = build_stun_binding_response(tx_id, addr[0], addr[1])
        self.transport.sendto(resp, addr)


class MockNostrRelay:
    def __init__(self):
        self.events: Dict[str, dict] = {}
        self.clients: Set[asyncio.StreamWriter] = set()

    def _matches(self, event: dict, flt: dict) -> bool:
        if "kinds" in flt and event.get("kind") not in flt["kinds"]:
            return False
        if "authors" in flt and event.get("pubkey") not in flt["authors"]:
            return False
        for key, vals in flt.items():
            if key.startswith("#") and len(key) == 2:
                tag_name = key[1]
                tag_vals = {t[1] for t in event.get("tags", []) if len(t) >= 2 and t[0] == tag_name}
                if not any(v in tag_vals for v in vals):
                    return False
        return True

    async def _send_text(self, writer: asyncio.StreamWriter, text: str):
        payload = text.encode("utf-8")
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", 0x81, length)
        elif length < 65536:
            header = struct.pack("!BBH", 0x81, 126, length)
        else:
            header = struct.pack("!BBQ", 0x81, 127, length)
        writer.write(header + payload)
        await writer.drain()

    async def _read_frame(self, reader: asyncio.StreamReader):
        hdr = await reader.readexactly(2)
        opcode = hdr[0] & 0x0F
        masked = (hdr[1] & 0x80) != 0
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        mask = await reader.readexactly(4) if masked else b""
        data = await reader.readexactly(length)
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, data

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            req = await reader.readuntil(b"\r\n\r\n")
            headers = {}
            for line in req.decode("latin1").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            ws_key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(
                hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            writer.write(resp.encode("ascii"))
            await writer.drain()
            self.clients.add(writer)

            while True:
                opcode, data = await self._read_frame(reader)
                if opcode == 0x8:  # close
                    break
                if opcode != 0x1:  # text only
                    continue
                msg = json.loads(data.decode("utf-8"))
                if not isinstance(msg, list) or not msg:
                    continue
                kind = msg[0]
                if kind == "EVENT" and len(msg) >= 2:
                    ev = msg[1]
                    ev_id = ev.get("id", "")
                    self.events[ev_id] = ev
                    await self._send_text(writer, json.dumps(["OK", ev_id, True, ""]))
                elif kind == "REQ" and len(msg) >= 3:
                    sub_id = msg[1]
                    filters: List[dict] = msg[2:]
                    matched = [
                        ev
                        for ev in self.events.values()
                        if any(self._matches(ev, flt) for flt in filters)
                    ]
                    matched.sort(key=lambda e: e.get("created_at", 0), reverse=True)
                    for ev in matched:
                        await self._send_text(writer, json.dumps(["EVENT", sub_id, ev]))
                    await self._send_text(writer, json.dumps(["EOSE", sub_id]))
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
            pass
        finally:
            self.clients.discard(writer)
            writer.close()


async def main():
    parser = argparse.ArgumentParser(description="ZeroWeft offline mock WAN services")
    parser.add_argument("--bind", default="203.0.113.1")
    parser.add_argument("--stun-port", type=int, default=3478)
    parser.add_argument("--nostr-port", type=int, default=8080)
    args = parser.parse_args()

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        StunProtocol, local_addr=(args.bind, args.stun_port)
    )
    relay = MockNostrRelay()
    server = await asyncio.start_server(relay.handle_client, args.bind, args.nostr_port)
    print(
        f"mock_wan_services: STUN udp://{args.bind}:{args.stun_port} "
        f"Nostr ws://{args.bind}:{args.nostr_port}",
        flush=True,
    )
    try:
        async with server:
            await server.serve_forever()
    finally:
        transport.close()


if __name__ == "__main__":
    asyncio.run(main())

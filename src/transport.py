"""Bounded JSON framing over mutual TLS, with certificate CN identity binding."""

import asyncio
import json
import pathlib
import ssl
import struct

from crypto_core import canonical

MAX_FRAME = 1024 * 1024
CERTIFICATE_PREFIX = "committee-"


def context(folder, server=False):
    folder = pathlib.Path(folder)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        ctx.check_hostname = False  # Explicit peer CN binding below.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(str(folder / "ca.crt"))
    ctx.load_cert_chain(str(folder / "node.crt"), str(folder / "node.key"))
    return ctx


def peer_identity(writer):
    cert = writer.get_extra_info("peercert")
    names = [v for row in cert.get("subject", ()) for k, v in row if k == "commonName"]
    if len(names) != 1 or not names[0].startswith(CERTIFICATE_PREFIX):
        raise ValueError("certificate_identity")
    return names[0][len(CERTIFICATE_PREFIX) :]


async def read_frame(reader):
    size = struct.unpack("!I", await reader.readexactly(4))[0]
    if not 0 < size <= MAX_FRAME:
        raise ValueError("frame_size")
    obj = json.loads((await reader.readexactly(size)).decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("frame_type")
    return obj


async def write_frame(writer, obj):
    payload = canonical(obj)
    if len(payload) > MAX_FRAME:
        raise ValueError("frame_size")
    writer.write(struct.pack("!I", len(payload)) + payload)
    await writer.drain()
    return 4 + len(payload)


async def rpc(peers, destination, obj, tls_context, timeout=30):
    async def exchange():
        host, port = peers[destination]
        reader, writer = await asyncio.open_connection(
            host, port, ssl=tls_context, server_hostname=None
        )
        try:
            if peer_identity(writer) != destination:
                raise ValueError("destination_identity_mismatch")
            sent = await write_frame(writer, obj)
            answer = await read_frame(reader)
            return answer, sent
        finally:
            writer.close()
            if hasattr(writer, "wait_closed"):
                await writer.wait_closed()

    return await asyncio.wait_for(exchange(), timeout)

"""The post-quantum probe: the hello we send and how we read each kind of answer."""

from __future__ import annotations

import asyncio
import struct

import pytest

from tests.conftest import FakeNetwork
from tests.test_scan import good_site
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import CheckOutcome, Severity, SiteReport
from webguild.scanner.engine import scan
from webguild.scanner.network import Network
from webguild.scanner.pqtls import (
    HRR_RANDOM,
    TLS13,
    X25519,
    X25519MLKEM768,
    NeedMore,
    PqAnswer,
    client_hello,
    mlkem768_public_key,
    parse_reply,
)


def extensions_of(hello: bytes) -> dict[int, bytes]:
    body = hello[9:]
    pos = 2 + 32
    pos += 1 + body[pos]                                     # session id
    pos += 2 + struct.unpack_from("!H", body, pos)[0]        # cipher suites
    pos += 1 + body[pos]                                     # compression
    end = pos + 2 + struct.unpack_from("!H", body, pos)[0]
    pos += 2
    out = {}
    while pos < end:
        kind, length = struct.unpack_from("!HH", body, pos)
        out[kind] = body[pos + 4:pos + 4 + length]
        pos += 4 + length
    return out


def server_hello(group: int | None, *, version: int = TLS13, retry: bool = False,
                 share: bytes = b"") -> bytes:
    exts = b""
    if version:
        exts += struct.pack("!HHH", 0x002B, 2, version)
    if group is not None:
        value = struct.pack("!H", group) if retry else (
            struct.pack("!HH", group, len(share)) + share)
        exts += struct.pack("!HH", 0x0033, len(value)) + value
    body = (b"\x03\x03" + (HRR_RANDOM if retry else bytes(32)) + b"\x20" + bytes(32)
            + b"\x13\x01\x00" + struct.pack("!H", len(exts)) + exts)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def test_hello_offers_hybrid_first_with_a_well_formed_key() -> None:
    hello = client_hello("shop.example.com")
    assert hello[:3] == b"\x16\x03\x01" and hello[5] == 0x01
    assert struct.unpack_from("!H", hello, 3)[0] == len(hello) - 5
    ext = extensions_of(hello)
    assert b"shop.example.com" in ext[0x0000]
    assert struct.unpack("!3H", ext[0x000A]) == (4, X25519MLKEM768, X25519)
    assert ext[0x002B] == b"\x02\x03\x04"
    group, length = struct.unpack_from("!HH", ext[0x0033], 2)
    assert group == X25519MLKEM768 and length == 1184 + 32


def test_mlkem_key_numbers_are_below_the_modulus() -> None:
    key = mlkem768_public_key()
    assert len(key) == 1184
    for i in range(0, 1152, 3):
        a = key[i] | ((key[i + 1] & 0x0F) << 8)
        b = (key[i + 1] >> 4) | (key[i + 2] << 4)
        assert a < 3329 and b < 3329


@pytest.mark.parametrize(("reply", "outcome", "group"), [
    (server_hello(X25519MLKEM768, share=bytes(1120)), "pq", "X25519MLKEM768"),
    (server_hello(X25519, retry=True), "classical", "X25519"),
    (server_hello(X25519, share=bytes(32)), "classical", "X25519"),
    (server_hello(None, version=0), "no-tls13", None),
    (b"\x15\x03\x03\x00\x02\x02\x28", "no-tls13", None),   # handshake_failure
    (b"\x15\x03\x03\x00\x02\x02\x50", "error", None),      # internal_error
    (b"HTTP/1.1 400 Bad Request\r\n", "error", None),
], ids=["ready", "retry", "classical", "tls12", "refused", "alert", "not-tls"])
def test_reading_the_answer(reply: bytes, outcome: str, group: str | None) -> None:
    answer = parse_reply(reply)
    assert answer.outcome == outcome
    assert answer.group == group


def test_answer_split_across_records_and_reads() -> None:
    whole = server_hello(X25519MLKEM768, share=bytes(1120))
    with pytest.raises(NeedMore):
        parse_reply(whole[:300])
    # The same handshake message split over two TLS records.
    handshake = whole[5:]
    split = b"".join(b"\x16\x03\x03" + struct.pack("!H", len(part)) + part
                     for part in (handshake[:100], handshake[100:]))
    assert parse_reply(split).ready


async def test_probe_over_a_real_socket() -> None:
    received = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.append(await reader.read(5000))
        reply = server_hello(X25519MLKEM768, share=bytes(1120))
        writer.write(reply[:50])            # arrives in pieces, like a real network
        await writer.drain()
        await asyncio.sleep(0.05)
        writer.write(reply[50:])
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    net = Network(ScannerConfig(timeout_seconds=5, public_only=False))
    try:
        answer = await net.pq_probe("127.0.0.1", port)
    finally:
        server.close()
        await net.aclose()
    assert answer == PqAnswer("pq", group="X25519MLKEM768")
    assert received[0][0] == 0x16


async def test_probe_refuses_private_addresses() -> None:
    net = Network(ScannerConfig(timeout_seconds=5))
    try:
        answer = await net.pq_probe("127.0.0.1", 443)
    finally:
        await net.aclose()
    assert answer.outcome == "error"


async def run_check(pq: PqAnswer) -> SiteReport:
    net = FakeNetwork(good_site, pq=pq)
    try:
        report = await scan([SiteConfig(name="shop", url="https://shop.example.com/")],
                            ScannerConfig(timeout_seconds=5), network=net,
                            only=["post-quantum"])
    finally:
        await net.aclose()
    return report.sites[0]


async def test_check_passes_when_ready() -> None:
    site = await run_check(PqAnswer("pq", group="X25519MLKEM768"))
    assert site.findings == [] and site.checks[0].outcome is CheckOutcome.PASSED


async def test_check_reports_classical_servers() -> None:
    site = await run_check(PqAnswer("classical", group="X25519"))
    [finding] = site.findings
    assert finding.check_id == "PQ-1" and finding.severity is Severity.LOW
    assert "X25519" in finding.detail


async def test_check_skips_when_the_server_cant_be_asked() -> None:
    site = await run_check(PqAnswer("error", detail="could not connect"))
    assert site.findings == [] and site.checks[0].outcome is CheckOutcome.SKIPPED


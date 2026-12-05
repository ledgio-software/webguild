"""Does a server accept post-quantum key exchange? Asked with a hand-built TLS 1.3 hello.

Python's ssl module can't offer or report X25519MLKEM768 until Python 3.15 with OpenSSL
3.5, so we write the first TLS message ourselves and read only the server's answer:

- We offer two groups, X25519MLKEM768 (post-quantum hybrid) and X25519, but send a key
  share for X25519MLKEM768 only.
- A server that supports it answers with a ServerHello carrying that group: ready.
- A server that doesn't asks for X25519 instead (a HelloRetryRequest): not ready.
- A server without TLS 1.3 answers with an alert or an older ServerHello.

We stop after the server's first message: no keys are agreed and nothing is sent after it,
so the probe is as light as a browser starting a connection.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

X25519MLKEM768 = 0x11EC
SECP256R1MLKEM768 = 0x11EB
X25519 = 0x001D
GROUP_NAMES = {
    X25519MLKEM768: "X25519MLKEM768", SECP256R1MLKEM768: "SecP256r1MLKEM768",
    X25519: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1",
}
PQ_GROUPS = {X25519MLKEM768, SECP256R1MLKEM768}

TLS13 = 0x0304
# SHA-256 of "HelloRetryRequest" (RFC 8446 4.1.3): the random value that marks a retry.
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

_Q = 3329  # ML-KEM's modulus


@dataclass(frozen=True)
class PqAnswer:
    """What the server said. outcome: "pq" | "classical" | "no-tls13" | "error"."""

    outcome: str
    group: str | None = None
    detail: str = ""

    @property
    def ready(self) -> bool:
        return self.outcome == "pq"


def mlkem768_public_key() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key (1184 bytes).

    Servers check that each of the 768 packed numbers is below the modulus, so random
    bytes would be refused. We never decapsulate, so the key only has to be well formed.
    """
    numbers = [int.from_bytes(os.urandom(2), "big") % _Q for _ in range(768)]
    out = bytearray()
    for a, b in zip(numbers[0::2], numbers[1::2], strict=True):
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def _vec16(body: bytes) -> bytes:
    return struct.pack("!H", len(body)) + body


def client_hello(host: str) -> bytes:
    """A TLS 1.3 ClientHello record offering X25519MLKEM768 first."""
    x25519 = X25519PrivateKey.generate().public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)
    share = mlkem768_public_key() + x25519  # X25519MLKEM768: ML-KEM first, then X25519
    name = host.encode("idna")
    extensions = b"".join((
        _ext(0x0000, _vec16(b"\x00" + _vec16(name))),                      # server_name
        _ext(0x000A, _vec16(struct.pack("!HH", X25519MLKEM768, X25519))),   # supported_groups
        _ext(0x000D, _vec16(struct.pack(                                    # signature_algorithms
            "!8H", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601))),
        _ext(0x0010, _vec16(b"\x02h2\x08http/1.1")),                        # ALPN
        _ext(0x002B, b"\x02" + struct.pack("!H", TLS13)),                   # supported_versions
        _ext(0x002D, b"\x01\x01"),                                          # psk_key_exchange_modes
        _ext(0x0033, _vec16(struct.pack("!HH", X25519MLKEM768, len(share)) + share)),  # key_share
    ))
    body = (
        b"\x03\x03" + os.urandom(32)            # legacy version, random
        + b"\x20" + os.urandom(32)              # session id (middlebox compatibility)
        + _vec16(struct.pack("!3H", 0x1301, 0x1302, 0x1303))
        + b"\x01\x00"                           # compression: none
        + _vec16(extensions)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


class NeedMore(Exception):
    """The server's first message hasn't fully arrived yet."""


def parse_reply(data: bytes) -> PqAnswer:
    """Read the server's first message. Raises NeedMore if it is incomplete."""
    if len(data) < 5:
        raise NeedMore
    kind = data[0]
    if kind == 0x15:  # alert
        if len(data) < 7:
            raise NeedMore
        # handshake_failure (40), protocol_version (70), insufficient_security (71): the
        # server found nothing it accepts among TLS 1.3 offers.
        code = data[6]
        if code in (40, 70, 71):
            return PqAnswer("no-tls13", detail=f"TLS alert {code}")
        return PqAnswer("error", detail=f"TLS alert {code}")
    if kind != 0x16:
        return PqAnswer("error", detail="the server didn't answer with TLS")

    handshake = bytearray()
    pos = 0
    while True:
        if len(data) < pos + 5:
            raise NeedMore
        if data[pos] != 0x16:
            return PqAnswer("error", detail="unexpected TLS record")
        length = struct.unpack_from("!H", data, pos + 3)[0]
        if len(data) < pos + 5 + length:
            raise NeedMore
        handshake += data[pos + 5:pos + 5 + length]
        pos += 5 + length
        if len(handshake) >= 4:
            need = 4 + int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= need:
                break
    if handshake[0] != 0x02:
        return PqAnswer("error", detail="the server's first message wasn't a ServerHello")
    try:
        return _server_hello(bytes(handshake[4:4 + int.from_bytes(handshake[1:4], "big")]))
    except (IndexError, struct.error):
        return PqAnswer("error", detail="malformed ServerHello")


def _server_hello(body: bytes) -> PqAnswer:
    random = body[2:34]
    sid_len = body[34]
    pos = 35 + sid_len + 2 + 1  # session id, cipher suite, compression
    version, group = None, None
    if pos + 2 <= len(body):
        end = pos + 2 + struct.unpack_from("!H", body, pos)[0]
        pos += 2
        while pos + 4 <= end:
            kind, length = struct.unpack_from("!HH", body, pos)
            value = body[pos + 4:pos + 4 + length]
            if kind == 0x002B and length >= 2:
                version = struct.unpack_from("!H", value)[0]
            elif kind == 0x0033 and length >= 2:
                group = struct.unpack_from("!H", value)[0]
            pos += 4 + length
    if version != TLS13:
        return PqAnswer("no-tls13", detail="the server chose TLS 1.2 or older")
    name = GROUP_NAMES.get(group, f"0x{group:04x}") if group is not None else None
    if random == HRR_RANDOM:
        # Asked for another group: it didn't take the post-quantum one we offered.
        return PqAnswer("classical", group=name, detail=f"the server asked for {name} instead")
    if group in PQ_GROUPS:
        return PqAnswer("pq", group=name)
    return PqAnswer("classical", group=name)

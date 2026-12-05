"""Stop the scanner from being used to reach private networks (SSRF protection).

The cloud fetches addresses that customers and anonymous visitors type in. Without this,
someone could make our servers fetch http://169.254.169.254/ (cloud credentials),
http://localhost:5432/ or machines on our private network.

The check happens at connection time, for every connection including each redirect: the
name is resolved once, every address must be on the public internet, and we connect to
exactly the address we checked. Checking the URL earlier is not enough, because DNS can
answer differently a moment later ("DNS rebinding").

The CLI does not use this: there, people scan their own machines on purpose.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Iterable
from typing import Any

import httpcore
import httpx

# Web ports only: the scanner must not become a port scanner for other services.
ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})
BLOCKED_MESSAGE = "not a public internet address"


class BlockedAddress(Exception):
    """The address is private, local, reserved, or uses a port we don't connect to."""


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%", 1)[0])  # drop an IPv6 zone like %eth0
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped  # ::ffff:127.0.0.1 is 127.0.0.1
    return addr.is_global and not addr.is_multicast


async def system_lookup(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


lookup = system_lookup  # tests replace this


async def resolve_public(host: str, port: int, wait: float | None = 10.0) -> list[str]:
    """The host's addresses, if all of them are public. Raises BlockedAddress or OSError."""
    if port not in ALLOWED_PORTS:
        raise BlockedAddress(f"port {port} is not a web port ({BLOCKED_MESSAGE})")
    async with asyncio.timeout(wait):
        ips = list(dict.fromkeys(await lookup(host, port)))
    if not ips:
        raise OSError(f"{host} has no addresses")
    # All must be public: a name with one public and one private address is refused too.
    private = [ip for ip in ips if not is_public_ip(ip)]
    if private:
        raise BlockedAddress(f"{host} points to {private[0]}, {BLOCKED_MESSAGE}")
    return ips


async def check_url_target(host: str, port: int) -> str | None:
    """For forms: a message if this address can't be monitored, None if it's fine.

    DNS failures are not reported here (the site may simply not exist yet); the connection
    check still applies on every later request.
    """
    try:
        await resolve_public(host, port)
    except BlockedAddress:
        if port not in ALLOWED_PORTS:
            return "Use a normal web address (ports 80, 443, 8080 or 8443)."
        return "This address is on a private network. WebGuild can only check public websites."
    except (OSError, TimeoutError):
        return None
    return None


class GuardedBackend(httpcore.AsyncNetworkBackend):
    """httpcore network backend that only connects to checked public addresses."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend):
        self.inner = inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109  (httpcore's interface)
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            ips = await resolve_public(host, port, timeout)
        except (BlockedAddress, OSError, TimeoutError) as exc:
            raise httpcore.ConnectError(str(exc) or exc.__class__.__name__) from exc
        last: Exception | None = None
        for ip in ips:  # TLS still verifies the certificate against `host` (SNI)
            try:
                return await self.inner.connect_tcp(ip, port, timeout, local_address,
                                                    socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        assert last is not None
        raise last

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None,  # noqa: ASYNC109  (httpcore's interface)
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError(f"unix sockets are {BLOCKED_MESSAGE}")

    async def sleep(self, seconds: float) -> None:
        await self.inner.sleep(seconds)


def guarded_transport(**kwargs: Any) -> httpx.AsyncHTTPTransport:
    """An httpx transport whose every connection goes through GuardedBackend."""
    transport = httpx.AsyncHTTPTransport(trust_env=False, **kwargs)
    pool = transport._pool
    # httpx has no public option for this; fail loudly if its internals ever change.
    if not hasattr(pool, "_network_backend"):
        raise RuntimeError("httpcore changed: cannot install the private-address guard")
    pool._network_backend = GuardedBackend(pool._network_backend)
    return transport

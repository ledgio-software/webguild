"""Network guard: the traces that common attack tools leave, seen from the machine itself.

- NetCat-style backdoors and bind shells open a port and wait: we list the listening ports
  (the cloud remembers the usual ones and alerts on new ones).
- ArpSpoof and Ettercap make the machine send its traffic to the attacker by claiming the
  router's address: the router's hardware address suddenly changes, or several addresses
  share it.
- Packet sniffers put a network card in promiscuous mode to capture everyone's traffic.

Only the results are sent (ports, program names, yes/no, counts): never traffic,
addresses or hardware addresses. Every probe has a time limit and never raises.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from webguild.agent.collect import _run
from webguild.core.agent_report import Listener, NetworkInfo

CHANGE_REMEMBERED = 24 * 3600  # a changed router address stays reported for a day
# Interfaces that are promiscuous by design (container and VM bridges).
VIRTUAL = ("lo", "veth", "docker", "br-", "virbr", "vnet", "cni", "flannel", "cali", "tap",
           "kube", "weave", "vmnet", "vboxnet")
DEFAULT = "0.0.0.0"  # noqa: S104  (the default route in `route print`, not a bind address)
_MAC = re.compile(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", re.IGNORECASE)


# ------------------------------------------------------------------------------ ports


def _program(pid: int | None) -> str | None:
    if not pid:
        return None
    with contextlib.suppress(psutil.Error, OSError):
        return psutil.Process(pid).name()[:100]
    return None


def _public(address: str) -> bool:
    try:
        return not ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return True


def listeners() -> list[Listener]:
    """TCP ports with a program waiting for connections (IPv4 and IPv6 merged)."""
    try:
        conns = psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError):
        return []
    found: dict[int, Listener] = {}
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        port, public = c.laddr.port, _public(c.laddr.ip)
        old = found.get(port)
        program = _program(c.pid) or (old.program if old else None)
        found[port] = Listener(port=port, program=program,
                               public=public or bool(old and old.public))
    return sorted(found.values(), key=lambda listener: listener.port)[:300]


# ------------------------------------------------------------------------------ router


def _mac(text: str) -> str | None:
    match = _MAC.search(text)
    if not match:
        return None
    mac = match.group(0).lower().replace("-", ":")
    first = int(mac[:2], 16)
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or first & 1:  # broadcast, multicast
        return None
    return mac


def parse_arp_windows(text: str) -> dict[str, str]:
    """`arp -a`: "  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic" (under each interface)."""
    table = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and _is_ipv4(parts[0]) and (mac := _mac(parts[1])):
            table[parts[0]] = mac
    return table


def parse_arp_linux(text: str) -> dict[str, str]:
    """/proc/net/arp: IP address, HW type, Flags, HW address, Mask, Device."""
    table = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[2] != "0x0" and (mac := _mac(parts[3])):
            table[parts[0]] = mac
    return table


def parse_route_windows(text: str) -> str | None:
    """`route print -4 0.0.0.0`: the default route with the lowest metric."""
    best: tuple[int, str] | None = None
    for line in text.splitlines():
        parts = line.split()
        if (len(parts) >= 5 and parts[0] == DEFAULT and parts[1] == DEFAULT
                and _is_ipv4(parts[2]) and parts[-1].isdigit()):
            metric = int(parts[-1])
            if best is None or metric < best[0]:
                best = (metric, parts[2])
    return best[1] if best else None


def parse_route_linux(text: str) -> str | None:
    """/proc/net/route: the gateway of the default route (little-endian hex)."""
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000" and parts[2] != "00000000":
            with contextlib.suppress(ValueError):
                return str(ipaddress.IPv4Address(bytes.fromhex(parts[2])[::-1]))
    return None


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="ascii", errors="replace")
    except OSError:
        return None


def gateway_and_table() -> tuple[str | None, dict[str, str]]:
    if sys.platform == "win32":
        route = _run(["route", "print", "-4", DEFAULT], timeout=10)
        arp = _run(["arp", "-a"], timeout=10)
        return (parse_route_windows(route) if route else None,
                parse_arp_windows(arp) if arp else {})
    if sys.platform.startswith("linux"):
        route, arp = _read("/proc/net/route"), _read("/proc/net/arp")
        return (parse_route_linux(route) if route else None,
                parse_arp_linux(arp) if arp else {})
    return None, {}


@dataclass
class GatewayWatcher:
    """Remembers the router's hardware address and notices when it changes."""

    ip: str | None = None
    mac: str | None = None
    changed_at: float | None = None

    def check(self, gateway: str | None, table: dict[str, str],
              now: float) -> tuple[bool | None, int | None]:
        mac = table.get(gateway) if gateway else None
        if gateway is None or mac is None:
            return None, None
        if gateway != self.ip:
            # A different network (a laptop that moved): start again, nothing suspicious.
            self.ip, self.mac, self.changed_at = gateway, mac, None
        elif mac != self.mac:
            self.mac, self.changed_at = mac, now
        changed = self.changed_at is not None and now - self.changed_at < CHANGE_REMEMBERED
        shared = sum(1 for ip, m in table.items() if m == mac and ip != gateway)
        return changed, shared


# ------------------------------------------------------------------------------ sniffing


def sniffing() -> list[str]:
    """Network cards in promiscuous mode (Linux; IFF_PROMISC = 0x100)."""
    if not sys.platform.startswith("linux"):
        return []
    found = []
    with contextlib.suppress(OSError):
        for path in sorted(Path("/sys/class/net").iterdir()):
            if path.name.startswith(VIRTUAL):
                continue
            flags = _read(str(path / "flags"))
            with contextlib.suppress(ValueError):
                if flags and int(flags.strip(), 16) & 0x100:
                    found.append(path.name[:40])
    return found[:20]


# ------------------------------------------------------------------------------ together


class NetGuard:
    def __init__(self) -> None:
        self.gateway = GatewayWatcher()

    def collect(self) -> NetworkInfo:
        gateway, table = gateway_and_table()
        changed, shared = self.gateway.check(gateway, table, time.monotonic())
        return NetworkInfo(listeners=listeners(), gateway_changed=changed,
                           gateway_shared=shared, sniffing=sniffing())

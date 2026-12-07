"""Network guard: the traces that common attack tools leave, seen from the machine itself.

- NetCat-style backdoors and bind shells open a port and wait: we list the listening ports
  (the cloud remembers the usual ones and alerts on new ones).
- ArpSpoof and Ettercap make the machine send its traffic to the attacker by claiming the
  router's address: the router's hardware address suddenly changes, or several addresses
  share it.
- Packet sniffers put a network card in promiscuous mode to capture everyone's traffic.
- An attacker's laptop or a planted device joins the local network: we count devices the
  machine sees that it never saw before (their hardware addresses are hashed and stay here).
- Infected machines phone home: connections to botnet control servers (a list the cloud
  sends, checked here) and to ports that backdoors, miners, IRC botnets and Tor use.

Only the results are sent (ports, program names, yes/no, counts): never traffic,
addresses or hardware addresses. Every probe has a time limit and never raises.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from webguild.agent.collect import _run
from webguild.core.agent_report import Listener, NetworkInfo, Outbound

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


# ------------------------------------------------------------------------------ devices


@dataclass
class DeviceWatch:
    """Remembers, per local network, the devices seen there, as salted hashes of their
    hardware addresses, in a small file next to the agent's settings, so a restart doesn't
    make every device look new. A network seen for the first time is learnt for an hour
    without counting anything as new (a laptop that moves isn't under attack)."""

    path: Path | None = None
    LEARN = 3600.0
    NEW = 24 * 3600.0
    FORGET = 30 * 24 * 3600.0
    MAX_NETWORKS = 20
    MAX_DEVICES = 2000

    def __post_init__(self) -> None:
        self.salt = secrets.token_hex(16)
        self.networks: dict[str, dict[str, object]] = {}
        self._saved_at = 0.0
        if self.path is not None:
            with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self.salt = str(data["salt"])
                self.networks = dict(data["networks"])

    def _hash(self, mac: str) -> str:
        return hashlib.sha256(f"{self.salt}:{mac}".encode()).hexdigest()[:24]

    def check(self, gateway: str | None, table: dict[str, str],
              now: float) -> tuple[int | None, int | None]:
        """(devices seen now, devices first seen in the last 24 hours)."""
        router = table.get(gateway) if gateway else None
        if router is None:
            return None, None
        here = {self._hash(mac) for ip, mac in table.items() if ip != gateway and mac != router}
        net = self.networks.setdefault(self._hash(router), {"since": now, "devices": {}})
        devices: dict[str, list[float]] = net["devices"]  # type: ignore[assignment]
        learning = now - float(net["since"]) < self.LEARN  # type: ignore[arg-type]
        changed = False
        for h in here:
            if h in devices:
                devices[h][1] = now
            elif len(devices) < self.MAX_DEVICES:
                devices[h] = [0.0 if learning else now, now]
                changed = True
        for h in [h for h, (_first, last) in devices.items() if last < now - self.FORGET]:
            del devices[h]
            changed = True
        net["seen"] = now
        if len(self.networks) > self.MAX_NETWORKS:
            oldest = min(self.networks, key=lambda k: float(self.networks[k].get("seen", 0)))
            del self.networks[oldest]
        if changed or now - self._saved_at > 3600:
            self._save(now)
        # first is 0 for devices learnt with the network: never new.
        new = sum(1 for first, _last in devices.values() if first and first > now - self.NEW)
        return len(here), new

    def _save(self, now: float) -> None:
        self._saved_at = now
        if self.path is None:
            return
        with contextlib.suppress(OSError):
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"salt": self.salt, "networks": self.networks}),
                           encoding="utf-8")
            with contextlib.suppress(OSError):
                os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)


# ------------------------------------------------------------------------------ outbound

# Remote ports that malware connects out to. Connections to them from a server are rare
# enough to mention; the cloud says how sure we are for each kind.
OUTBOUND_PORTS: dict[int, str] = {
    **dict.fromkeys((4444, 4445, 1337, 31337, 12345, 54321), "backdoor"),  # Metasploit, RATs
    **dict.fromkeys((3333, 14433, 14444, 45560, 45700), "miner"),  # mining pools (stratum)
    **dict.fromkeys((6660, 6665, 6666, 6667, 6668, 6669, 6697), "irc"),  # IRC botnets
    **dict.fromkeys((9001, 9030), "tor"),  # Tor relays
}
REASON_ORDER = ("botnet", "backdoor", "miner", "irc", "tor")


def _remote(address: str) -> str | None:
    """The address as text if it is a public one, else None."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if ip.is_global else None


def outbound(bad: frozenset[str], conns: list | None = None) -> list[Outbound]:
    """Connections this machine opened to a botnet server or a malware port, counted per
    (reason, port, program). Connections into our own listening ports are skipped."""
    if conns is None:
        try:
            conns = psutil.net_connections(kind="tcp")
        except (psutil.Error, OSError):
            return []
    listening = {c.laddr.port for c in conns if c.status == psutil.CONN_LISTEN and c.laddr}
    counts: dict[tuple[str, int, str | None], int] = {}
    for c in conns:
        if (not c.raddr or c.status not in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT)
                or (c.laddr and c.laddr.port in listening)):
            continue
        ip = _remote(c.raddr.ip)
        if ip is None:
            continue
        reason = "botnet" if ip in bad else OUTBOUND_PORTS.get(c.raddr.port)
        if reason is None:
            continue
        key = (reason, c.raddr.port, _program(c.pid))
        counts[key] = counts.get(key, 0) + 1
    found = [Outbound(reason=r, port=port, program=prog, count=n)
             for (r, port, prog), n in counts.items()]
    found.sort(key=lambda o: (REASON_ORDER.index(o.reason), o.port, o.program or ""))
    return found[:20]


# ------------------------------------------------------------------------------ together


class NetGuard:
    BLOCKLIST_EVERY = 6 * 3600.0
    BLOCKLIST_RETRY = 1800.0

    def __init__(self, directory: Path | None = None) -> None:
        self.gateway = GatewayWatcher()
        self.devices = DeviceWatch(directory / "devices.json" if directory else None)
        self.bad: frozenset[str] | None = None  # botnet addresses, once the cloud sent them
        self._next_blocklist = 0.0

    def blocklist_due(self, now: float) -> bool:
        return now >= self._next_blocklist

    def set_blocklist(self, ips: list[str] | None, now: float) -> None:
        """New addresses from the cloud, or None after a failed fetch (keep the old ones)."""
        if ips is None:
            self._next_blocklist = now + self.BLOCKLIST_RETRY
            return
        self.bad = frozenset(ip for ip in (_remote(i) for i in ips) if ip)
        self._next_blocklist = now + self.BLOCKLIST_EVERY

    def collect(self) -> NetworkInfo:
        gateway, table = gateway_and_table()
        changed, shared = self.gateway.check(gateway, table, time.monotonic())
        devices, new = self.devices.check(gateway, table, time.time())
        return NetworkInfo(listeners=listeners(), gateway_changed=changed,
                           gateway_shared=shared, sniffing=sniffing(),
                           devices=devices, new_devices=new,
                           outbound=outbound(self.bad or frozenset()),
                           blocklist=len(self.bad) if self.bad is not None else None)

"""Services on the site's server that should not face the internet: remote access,
databases, server control APIs and FTP. These are how most break-ins start.

A deep check (verified sites only): we connect to each port and close the connection at
once. Nothing is sent, so no service sees a login attempt. Sites behind a CDN usually show
nothing here, because the CDN only passes web traffic on.
"""

from __future__ import annotations

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check

# port -> (check id, service, severity)
RISKY: dict[int, tuple[str, str, Severity]] = {
    3389: ("NET-1", "Remote Desktop (RDP)", Severity.HIGH),
    5900: ("NET-1", "VNC remote desktop", Severity.HIGH),
    23: ("NET-1", "Telnet", Severity.HIGH),
    445: ("NET-1", "Windows file sharing (SMB)", Severity.CRITICAL),
    139: ("NET-1", "Windows file sharing (NetBIOS)", Severity.HIGH),
    3306: ("NET-2", "MySQL / MariaDB", Severity.HIGH),
    5432: ("NET-2", "PostgreSQL", Severity.HIGH),
    1433: ("NET-2", "Microsoft SQL Server", Severity.HIGH),
    1521: ("NET-2", "Oracle Database", Severity.HIGH),
    27017: ("NET-2", "MongoDB", Severity.HIGH),
    6379: ("NET-2", "Redis", Severity.HIGH),
    9200: ("NET-2", "Elasticsearch", Severity.HIGH),
    5984: ("NET-2", "CouchDB", Severity.HIGH),
    11211: ("NET-2", "Memcached", Severity.HIGH),
    2375: ("NET-3", "Docker API without TLS", Severity.CRITICAL),
    2379: ("NET-3", "etcd (Kubernetes' database)", Severity.HIGH),
    10250: ("NET-3", "Kubernetes kubelet", Severity.HIGH),
    6443: ("NET-3", "Kubernetes API", Severity.MEDIUM),
    21: ("NET-4", "FTP", Severity.MEDIUM),
    22: ("NET-5", "SSH", Severity.INFO),
}


@check("open-services", ids=("NET-1", "NET-2", "NET-3", "NET-4", "NET-5"), deep=True,
       description="No remote access, databases or control APIs open to the internet")
async def open_services(ctx: ScanContext) -> None:
    found = await ctx.open_ports(sorted(RISKY))
    if found is None:
        raise CheckSkipped("could not look up the site's addresses")
    by_port: dict[int, list[str]] = {}
    for ip, ports in found.items():
        for port in ports:
            by_port.setdefault(port, []).append(ip)
    for port in sorted(by_port, key=lambda p: (RISKY[p][0], p)):
        check_id, service, severity = RISKY[port]
        addresses = ", ".join(by_port[port])
        ctx.add(check_id, severity,
                f"{service} (port {port}) accepts connections from the internet on "
                f"{addresses}, the server behind {ctx.host}.",
                port=port, service=service, addresses=by_port[port])

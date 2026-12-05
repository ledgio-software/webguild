"""The agent's SSH check: read the server's greeting and algorithm list, never log in."""

from __future__ import annotations

import socket
import struct
import threading
from datetime import UTC, datetime

from webguild.agent.collect import parse_kexinit, ssh_info
from webguild.cloud import agents
from webguild.cloud.models import Agent
from webguild.core.agent_report import Report, SshInfo

MODERN = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
OLD = "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"


def kexinit_packet(kex: str) -> bytes:
    def name_list(value: str) -> bytes:
        return struct.pack("!I", len(value)) + value.encode()

    payload = (b"\x14" + bytes(16) + name_list(kex) + name_list("ssh-ed25519")
               + name_list("aes128-ctr") * 2 + name_list("hmac-sha2-256") * 2
               + name_list("none") * 2 + name_list("") * 2 + b"\x00" + bytes(4))
    padding = 8 - (len(payload) + 5) % 8 + 8
    return struct.pack("!IB", len(payload) + padding + 1, padding) + payload + bytes(padding)


def fake_ssh_server(kex: str, *, preamble: bytes = b"") -> tuple[int, list[bytes]]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    heard: list[bytes] = []

    def serve() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.sendall(preamble + b"SSH-2.0-OpenSSH_9.9p1 Ubuntu-3\r\n")
            heard.append(conn.recv(256))
            packet = kexinit_packet(kex)
            conn.sendall(packet[:20])  # in two pieces, like a real network
            conn.sendall(packet[20:])
            conn.recv(256)
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], heard


def test_parse_kexinit() -> None:
    packet = kexinit_packet(MODERN)
    length, padding = struct.unpack_from("!IB", packet)
    assert parse_kexinit(packet[5:4 + length - padding])[0] == "mlkem768x25519-sha256"


def test_modern_ssh_server_is_quantum_ready() -> None:
    port, heard = fake_ssh_server(MODERN, preamble=b"Welcome\r\n")
    info = ssh_info(port=port)
    assert info == SshInfo(software="OpenSSH_9.9p1", pq_kex=True, kex=MODERN.split(","))
    assert heard[0].startswith(b"SSH-2.0-WebGuildAgent_")


def test_old_ssh_server_is_not() -> None:
    port, _ = fake_ssh_server(OLD)
    info = ssh_info(port=port)
    assert info is not None and not info.pq_kex


def test_nothing_listening() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free = s.getsockname()[1]
    assert ssh_info(port=free, timeout=1) is None


def test_problem_only_for_old_ssh() -> None:
    def problems(ssh: SshInfo | None) -> dict[str, agents.Problem]:
        agent = Agent(name="x", disk_percent=90)
        agent.report = Report(
            agent_version="0.1.0", hostname="web-1", os="linux", os_version="Ubuntu",
            boot_time=datetime(2026, 12, 1, tzinfo=UTC), cpu_percent=1, memory_percent=1,
            ssh=ssh).model_dump(mode="json")
        return agents.problems(agent)

    assert problems(None) == {}
    assert problems(SshInfo(software="OpenSSH_9.9p1", pq_kex=True)) == {}
    found = problems(SshInfo(software="OpenSSH_8.2p1", pq_kex=False))
    assert found["ssh_pq"].severity == "low" and "OpenSSH_8.2p1" in found["ssh_pq"].text

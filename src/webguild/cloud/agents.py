"""Systems: servers and computers running the WebGuild Agent.

The web app only stores reports (record_report). The worker decides each system's state and
its problems, and sends alerts, so alerts follow one set of rules (worker.run_agents).

Our outage is not their outage: an agent can only report while our web app is up, so a
system is only called offline if our web app was up when its report was due (as for Pulse).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from webguild.cloud import pulse
from webguild.cloud.models import Agent, ServiceStatus
from webguild.cloud.security import token_hash
from webguild.core.agent_report import (
    INTERVAL_SECONDS,
    AgentConfig,
    Hardening,
    NetworkInfo,
    Report,
    Security,
)

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O or 1/I
CODE_VALID = timedelta(hours=1)
# Two missed reports (plus a little slack) before a system counts as offline.
OFFLINE_AFTER = timedelta(seconds=2 * INTERVAL_SECONDS + 30)
OLD_SIGNATURES_DAYS = 7
DISK_CHOICES = (80, 85, 90, 95)


# ------------------------------------------------------------------------------ enrolment


def new_code() -> str:
    """A one-time code like ABCD-2345, easy to read out and type."""
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def normalise_code(code: str) -> str:
    raw = "".join(c for c in code.upper() if c.isalnum())
    return f"{raw[:4]}-{raw[4:]}"


def set_code(agent: Agent, now: datetime) -> str:
    code = new_code()
    agent.enroll_code_hash = token_hash(code)
    agent.enroll_expires_at = now + CODE_VALID
    return code


def config_for(agent: Agent) -> AgentConfig:
    return AgentConfig(services=list(agent.watch_services or []), local_url=agent.local_url,
                       disk_percent=agent.disk_percent, watch_folder=agent.watch_folder,
                       files_baseline=agent.files_baseline or 0)


# ------------------------------------------------------------------------------ reports


def record_report(agent: Agent, report: Report, now: datetime) -> None:
    """Store the newest report. Caller commits."""
    agent.report = report.model_dump(mode="json")
    agent.hostname = report.hostname
    agent.os = report.os
    agent.os_version = report.os_version
    agent.agent_version = report.agent_version
    agent.last_seen_at = now
    agent.reports += 1
    agent.dirty = True
    if agent.known_ports is None and report.network is not None:
        agent.known_ports = baseline_ports(report)
    if (agent.known_admins is None and report.security is not None
            and report.security.admins is not None):
        agent.known_admins = sorted(report.security.admins)


# Ports that backdoors and remote-control tools use by default (Metasploit, NetBus, IRC
# bots, ...). Never learnt as normal: they must be allowed by hand.
SUSPICIOUS_PORTS = {1337, 4444, 5555, 6666, 6667, 12345, 31337, 54321}


def baseline_ports(report: Report) -> list[str]:
    """The machine's usual ports: what is open the first time we hear from it."""
    if report.network is None:
        return []
    return sorted({lst.key for lst in report.network.listeners
                   if lst.public and lst.port not in SUSPICIOUS_PORTS})


def allow_port(agent: Agent, key: str) -> bool:
    """Mark a listening port as normal ("*": all open now). Caller commits."""
    report = Report.model_validate(agent.report) if agent.report else None
    current = ({lst.key for lst in report.network.listeners if lst.public}
               if report and report.network else set())
    wanted = current if key == "*" else {key} & current
    if not wanted:
        return False
    agent.known_ports = sorted(set(agent.known_ports or []) | wanted)
    agent.dirty = True
    return True


@dataclass(frozen=True)
class Problem:
    severity: str
    text: str

    def as_json(self) -> dict[str, str]:
        return {"severity": self.severity, "text": self.text}


def problems(agent: Agent) -> dict[str, Problem]:
    """The problems in the latest report, keyed so the same problem keeps its key."""
    if not agent.report:
        return {}
    report = Report.model_validate(agent.report)
    found: dict[str, Problem] = {}
    for d in report.disks:
        if d.percent >= agent.disk_percent:
            found[f"disk:{d.mount}"] = Problem(
                "high", f"Disk {d.mount} is {d.percent:.0f}% full "
                        f"({size(d.total_bytes - d.used_bytes)} free).")
    watched = set(agent.watch_services or [])
    for s in report.services:
        if s.name not in watched:
            continue  # the agent reports what it was told; ignore leftovers
        if s.running is None:
            found[f"service:{s.name}"] = Problem(
                "medium", f"No service or program called {s.name} was found.")
        elif not s.running:
            found[f"service:{s.name}"] = Problem("high", f"{s.name} is not running.")
    if (u := report.local_url) is not None and agent.local_url and not u.ok:
        why = f"answered {u.status}" if u.status else (u.error or "did not answer")
        found["local_url"] = Problem(
            "high", f"{u.url} {why} when checked from the server itself.")
    if (w := report.windows) is not None:
        if w.defender_on is False:
            found["defender"] = Problem(
                "high", "Microsoft Defender antivirus or real-time protection is off.")
        elif w.signatures_age_days is not None and w.signatures_age_days > OLD_SIGNATURES_DAYS:
            found["defender_signatures"] = Problem(
                "medium", f"Defender's virus definitions are {w.signatures_age_days} days "
                          "old.")
        if w.updates_pending:
            found["updates"] = Problem(
                "medium", f"{w.updates_pending} Windows update"
                          f"{'s are' if w.updates_pending != 1 else ' is'} waiting to be "
                          "installed.")
    if (n := report.network) is not None:
        found.update(network_problems(agent, n))
    found.update(vuln_problems(agent))
    if (sec := report.security) is not None:
        found.update(security_problems(agent, sec))
    if (h := report.ssh) is not None and not h.pq_kex:
        found["ssh_pq"] = Problem(
            "low", f"SSH ({h.software or 'the SSH server'}) doesn't offer post-quantum key "
                   "exchange, so recorded logins could be decrypted later. Upgrade to "
                   "OpenSSH 9.0 or newer.")
    if (hd := report.hardening) is not None:
        found.update(hardening_problems(hd))
    return found


SSHD = "/etc/ssh/sshd_config"


def hardening_problems(h: Hardening) -> dict[str, Problem]:
    """Weak logins and switched-off protections (see agent/hardening.py)."""
    found: dict[str, Problem] = {}
    if h.ssh_empty_passwords:
        found["ssh_empty"] = Problem(
            "critical", "SSH lets accounts with an empty password log in. Set "
                        f"PermitEmptyPasswords no in {SSHD} and restart SSH.")
    if h.ssh_root_login == "yes" and h.ssh_password_login:
        found["ssh_root"] = Problem(
            "high", "SSH lets root log in with a password: bots guess root passwords all day. "
                    f"Set PermitRootLogin no (or prohibit-password) in {SSHD}.")
    elif h.ssh_root_login == "yes":
        found["ssh_root"] = Problem(
            "low", f"SSH lets root log in directly. Log in as a normal user and use sudo: set "
                   f"PermitRootLogin no in {SSHD}.")
    if h.ssh_password_login:
        found["ssh_passwords"] = Problem(
            "medium", "SSH accepts passwords, so one weak password lets a bot in. Use SSH "
                      f"keys and set PasswordAuthentication no (and KbdInteractiveAuthentication "
                      f"no) in {SSHD}.")
    if h.firewall == "":
        found["firewall"] = Problem(
            "low", "No firewall is running on this server (ufw, firewalld or nftables). Turn "
                   "one on (sudo ufw allow OpenSSH && sudo ufw enable), unless your hosting "
                   "provider's firewall already blocks everything you don't use.")
    if h.auto_updates is False:
        found["auto_updates"] = Problem(
            "low", "Automatic security updates are off, so holes stay open until someone "
                   "updates by hand. Turn on unattended-upgrades (Debian, Ubuntu) or "
                   "dnf-automatic (Fedora, RHEL).")
    if h.firewall_off:
        public = "Public" in h.firewall_off
        found["windows_firewall"] = Problem(
            "high" if public else "medium",
            f"Windows Firewall is off for {', '.join(h.firewall_off)} networks"
            + (": on public Wi-Fi everything on this computer is reachable" if public else "")
            + ". Turn it on in Windows Security, Firewall & network protection.")
    if h.smb1:
        found["smb1"] = Problem(
            "high", "The old SMBv1 file sharing is on. WannaCry and NotPetya spread through "
                    "it. Turn it off: Turn Windows features on or off, untick SMB 1.0/CIFS "
                    "File Sharing Support.")
    if h.rdp_enabled and h.rdp_nla is False:
        found["rdp_nla"] = Problem(
            "high", "Remote Desktop is on without Network Level Authentication, so anyone can "
                    "reach the login screen and attack it before signing in. Turn on 'Allow "
                    "connections only from computers running Remote Desktop with Network "
                    "Level Authentication' in Remote Desktop settings.")
    return found



BRUTE_FORCE = 30  # failed logins in 15 minutes: more than people mistyping


def security_problems(agent: Agent, sec: Security) -> dict[str, Problem]:
    found: dict[str, Problem] = {}
    if sec.failed_logins is not None and sec.failed_logins >= BRUTE_FORCE:
        found["brute_force"] = Problem(
            "high", f"Someone may be guessing passwords: {sec.failed_logins} failed logins "
                    "in the last 15 minutes.")
    if sec.admins is not None and agent.known_admins is not None:
        for name in sorted(set(sec.admins) - set(agent.known_admins)):
            found[f"admin:{name}"] = Problem(
                "high", f"New administrator account: {name}. If nobody on your team added "
                        "it, an attacker may have.")
    f = sec.files
    if f is not None and agent.watch_folder and f.folder == agent.watch_folder \
            and f.baseline == (agent.files_baseline or 0):
        if f.error:
            found["files_error"] = Problem("medium", f"Website folder {f.folder}: {f.error}")
        if f.scripts_added:
            more = len(f.scripts_added) - 3
            names = ", ".join(f.scripts_added[:3]) + (f" and {more} more" if more > 0 else "")
            found["files_scripts"] = Problem(
                "critical", f"New script files in the website folder: {names}. Attackers "
                            "upload files like these (webshells) to take control.")
        others = f.added_count - len(f.scripts_added) + f.changed_count + f.removed_count
        if others > 0:
            found["files_changed"] = Problem(
                "medium", f"{others} file{'s' if others != 1 else ''} in the website folder "
                          f"changed ({f.added_count} added, {f.changed_count} changed, "
                          f"{f.removed_count} removed). If you didn't update the site, check "
                          "them.")
    return found


def absolute_path(path: str) -> bool:
    """A full Linux or Windows path (we can't check it exists: it is on the customer's
    machine)."""
    windows = len(path) > 2 and path[0].isalpha() and path[1:3] in (":\\", ":/")
    return path.startswith("/") or windows


def allow_admin(agent: Agent, name: str) -> bool:
    """Mark an administrator account as expected. Caller commits."""
    report = Report.model_validate(agent.report) if agent.report else None
    current = set(report.security.admins or []) \
        if report and report.security and report.security.admins else set()
    if name not in current:
        return False
    agent.known_admins = sorted(set(agent.known_admins or []) | {name})
    agent.dirty = True
    return True


def accept_files(agent: Agent) -> None:
    """The current website files are fine: the agent takes a new snapshot. Caller commits."""
    agent.files_baseline = (agent.files_baseline or 0) + 1
    agent.dirty = True


def vuln_problems(agent: Agent) -> dict[str, Problem]:
    """High and critical holes one package at a time; the rest as one line."""
    found: dict[str, Problem] = {}
    rest = []
    for v in agent.vulns or []:
        if v.get("exploited"):
            fix = (f"Update it to {v['fixed']} now." if v.get("fixed") else
                   "No update yet: limit who can reach it, or turn it off, until there is.")
            ransom = " Ransomware gangs use it." if v.get("ransomware") else ""
            found[f"vuln:{v['package']}"] = Problem(
                "critical", f"{v['package']} {v['version']} has a hole that attackers are "
                            f"using right now ({', '.join(v['exploited'][:2])}, on CISA's "
                            f"known exploited list).{ransom} {fix}")
        elif v["severity"] in ("critical", "high"):
            holes = f"{v['count']} known security hole{'s' if v['count'] != 1 else ''}"
            found[f"vuln:{v['package']}"] = Problem(
                v["severity"], f"{v['package']} {v['version']} has {holes} "
                               f"({', '.join(v['ids'][:2])}). Update it to {v['fixed']}.")
        else:
            rest.append(v)
    if rest:
        worst = "medium" if any(v["severity"] == "medium" for v in rest) else "low"
        names = ", ".join(v["package"] for v in rest[:5]) + (", ..." if len(rest) > 5 else "")
        found["vulns"] = Problem(
            worst, f"{len(rest)} more package{'s have' if len(rest) != 1 else ' has'} "
                   f"security updates waiting ({names}).")
    return found


def network_problems(agent: Agent, n: NetworkInfo) -> dict[str, Problem]:
    found: dict[str, Problem] = {}
    known = set(agent.known_ports) if agent.known_ports is not None else None
    for lst in n.listeners:
        if not lst.public or known is None or lst.key in known:
            continue
        who = lst.program or "an unknown program"
        if lst.port in SUSPICIOUS_PORTS:
            found[f"port:{lst.key}"] = Problem(
                "critical", f"Port {lst.port} is open to the network ({who}). Backdoors and "
                            "remote-control tools use this port by default.")
        else:
            found[f"port:{lst.key}"] = Problem(
                "medium", f"New port {lst.port} is open to the network ({who}). If you "
                          "didn't install this, it may be a backdoor.")
    if n.gateway_changed:
        found["gateway_changed"] = Problem(
            "high", "The router's hardware address changed in the last 24 hours. If the "
                    "router wasn't replaced, someone on the network may be redirecting "
                    "traffic (ARP spoofing).")
    if n.gateway_shared:
        found["gateway_shared"] = Problem(
            "high", f"{n.gateway_shared} other device{'s' if n.gateway_shared != 1 else ''} "
                    "on the network claim the router's hardware address: a sign of ARP "
                    "spoofing (traffic being redirected through another machine).")
    for name in n.sniffing:
        found[f"sniffing:{name}"] = Problem(
            "medium", f"Network card {name} is capturing all traffic on the network "
                      "(promiscuous mode). Expected only while someone runs a packet sniffer "
                      "on purpose.")
    if n.new_devices:
        many = n.new_devices >= NEW_DEVICES_MANY
        found["new_devices"] = Problem(
            "medium" if many else "low",
            f"{n.new_devices} new device{'s' if n.new_devices != 1 else ''} joined this "
            "machine's local network in the last 24 hours. If you don't know "
            f"{'them' if n.new_devices != 1 else 'it'}, check your router's list of "
            "connected devices: attackers plant small devices or join Wi-Fi to reach "
            "servers from the inside.")
    for o in n.outbound:
        who = o.program or "an unknown program"
        times = f"{o.count} connection{'s' if o.count != 1 else ''}"
        severity, text = OUTBOUND_TEXT[o.reason]
        found[f"outbound:{o.reason}:{o.port}:{o.program or ''}"] = Problem(
            severity, f"{who} has {times} to {text.format(port=o.port)}")
    return found


NEW_DEVICES_MANY = 5
OUTBOUND_TEXT = {
    "botnet": ("critical", "a known botnet control server (abuse.ch Feodo Tracker). This "
                           "machine is probably infected: take it off the network, then "
                           "check it with an up-to-date antivirus or reinstall it."),
    "backdoor": ("high", "port {port} on the internet, the default port of hacking tools "
                         "such as Metasploit and remote-access trojans. If you don't know "
                         "this program, the machine may be controlled by someone else."),
    "miner": ("high", "port {port} on the internet, used by cryptocurrency mining pools. "
                      "Attackers install miners on servers they break into; if you didn't, "
                      "find and remove the program."),
    "irc": ("medium", "an IRC chat server (port {port}). Old botnets take their orders over "
                      "IRC; servers rarely chat. If you don't know why, check the program."),
    "tor": ("low", "the Tor network (port {port}). Malware uses Tor to hide where it "
                   "reports to; fine if you run Tor on purpose."),
}

def boot_time(agent: Agent) -> datetime | None:
    raw = agent.report.get("boot_time") if agent.report else None
    return Report.model_validate(agent.report).boot_time if raw else None


def size(n: int) -> str:
    size = float(n)
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


# ------------------------------------------------------------------------------ state


def target_state(agent: Agent, now: datetime, web: ServiceStatus | None) -> str | None:
    """new | online | offline, or None to wait (our own outage may be the cause)."""
    if agent.last_seen_at is None:
        return "new"
    if now - agent.last_seen_at <= OFFLINE_AFTER:
        return "online"
    if web is None or now - web.last_seen > pulse.STALE_AFTER:
        return None  # we are (or were just) down ourselves: hold
    expected = agent.last_seen_at + timedelta(seconds=INTERVAL_SECONDS)
    if web.up_since > expected and now < web.up_since + OFFLINE_AFTER:
        return None  # we were down when its report was due: give it time to reconnect
    return "offline"


def summary(agent: Agent) -> dict[str, Any]:
    """Numbers for the dashboard from the latest report."""
    if not agent.report:
        return {}
    r = Report.model_validate(agent.report)
    return {"report": r, "worst_disk": max((d.percent for d in r.disks), default=None)}

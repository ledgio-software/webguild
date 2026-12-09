"""PDF reports: one site in detail, or the whole account for the month.

Paid plans download them; on the Agency plan they carry the agency's own name, colour and
logo instead of WebGuild's, so agencies can hand them to their clients.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import SimpleNamespace

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud import decisions, pulse
from webguild.cloud.models import (
    Agent,
    Alert,
    FindingDecision,
    FindingRow,
    Heartbeat,
    Organization,
    Site,
)
from webguild.cloud.plans import get_plan
from webguild.cloud.summary import downtime
from webguild.cloud.timefmt import format_duration
from webguild.core.grade import grade

PERIOD = timedelta(days=30)
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SERIOUS = ("critical", "high", "medium")  # worth a full write-up; the rest are grouped
SEVERITY_COLORS = {"critical": (176, 0, 32), "high": (214, 69, 65), "medium": (230, 145, 30),
                   "low": (70, 130, 180), "info": (120, 120, 120)}
DEFAULT_COLOR = "#1a5fb4"
MAX_LOGO_BYTES = 300_000
COMPRESS = True  # tests turn it off to read the text

# The built-in PDF fonts only know Latin-1; swap the usual typographic characters.
_PLAIN = str.maketrans({  # by code point: curly quotes, dashes, ellipsis, arrow...
    0x2018: "'", 0x2019: "'", 0x201C: '"', 0x201D: '"', 0x2013: "-", 0x2014: "-",
    0x2026: "...", 0x2192: "->", 0x2022: "-", 0x00A0: " ", 0x2264: "<=", 0x2265: ">=",
})


def plain(text: object) -> str:
    return str(text or "").translate(_PLAIN).encode("latin-1", "replace").decode("latin-1")


def hex_to_rgb(value: str | None) -> tuple[int, int, int]:
    value = (value or DEFAULT_COLOR).lstrip("#")
    try:
        return (int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16))
    except (ValueError, IndexError):
        return hex_to_rgb(DEFAULT_COLOR)


def check_logo(data: bytes) -> str | None:
    """None if it is a usable PNG or JPEG logo, else why not."""
    if len(data) > MAX_LOGO_BYTES:
        return "The logo must be smaller than 300 KB."
    from PIL import Image, UnidentifiedImageError

    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.format not in ("PNG", "JPEG"):
                return "The logo must be a PNG or JPEG image."
            if img.width > 3000 or img.height > 3000:
                return "The logo must be at most 3000 pixels wide and high."
            img.verify()
    except (UnidentifiedImageError, OSError, ValueError):
        return "That file isn't a picture we can read."
    return None


# ------------------------------------------------------------------------------ data


@dataclass
class Brand:
    name: str
    color: tuple[int, int, int]
    logo: bytes | None
    white_label: bool


def brand_for(org: Organization) -> Brand:
    if get_plan(org.plan).white_label:
        return Brand(org.brand_name or org.name, hex_to_rgb(org.brand_color), org.brand_logo,
                     True)
    return Brand("WebGuild", hex_to_rgb(DEFAULT_COLOR), None, False)


@dataclass
class SiteData:
    site: Site
    grade_letter: str | None
    grade_summary: str
    uptime_percent: float | None
    outages: int
    down_for: timedelta
    open_problems: list[FindingRow]
    accepted: list[tuple[FindingRow, FindingDecision]]
    alerts: list[Alert] = field(default_factory=list)


async def site_data(db: AsyncSession, site: Site, now: datetime) -> SiteData:
    start = now - PERIOD
    outages, down_for = await downtime(db, site, start, now)
    since = max(start, site.created_at) if site.created_at else start
    watched = now - since
    uptime = (100 * (1 - down_for / watched)) if watched > timedelta(0) else None
    findings: list[FindingRow] = []
    if site.last_scan_id:
        findings = list((await db.execute(
            select(FindingRow).where(FindingRow.scan_id == site.last_scan_id,
                                     FindingRow.org_id == site.org_id)
            .order_by(FindingRow.rank.desc(), FindingRow.check_id))).scalars().all())
    decided = await decisions.for_site(db, site)
    open_ = sorted((f for f in findings if (f.check_id, f.title) not in decided),
                   key=lambda f: SEVERITY_ORDER.index(f.severity)
                   if f.severity in SEVERITY_ORDER else len(SEVERITY_ORDER))
    accepted = [(f, decided[(f.check_id, f.title)]) for f in findings
                if (d := decided.get((f.check_id, f.title))) and d.status == decisions.ACCEPTED]
    letter, summary = None, "Not scanned yet."
    if site.last_scan_id:
        g = grade(SimpleNamespace(severity=f.severity) for f in open_)  # type: ignore[misc]
        letter, summary = g.letter, g.summary
    alerts = list((await db.execute(
        select(Alert).where(Alert.site_id == site.id, Alert.org_id == site.org_id,
                            Alert.created_at >= start)
        .order_by(Alert.created_at.desc()).limit(15))).scalars().all())
    return SiteData(site, letter, summary, uptime, outages, down_for, open_, accepted, alerts)


# ------------------------------------------------------------------------------ drawing


class Report(FPDF):
    def __init__(self, brand: Brand, title: str) -> None:
        super().__init__(format="A4")
        self.brand = brand
        self.report_title = title
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(16, 16, 16)
        self.set_title(plain(title))
        self.set_author(plain(brand.name))
        self.set_creator("WebGuild")
        self.set_compression(COMPRESS)

    def header(self) -> None:
        r, g, b = self.brand.color
        self.set_fill_color(r, g, b)
        self.rect(0, 0, self.w, 4, "F")
        if self.page_no() > 1:
            self.set_y(8)
            self.set_font("Helvetica", "", 8)
            self.set_text_color(120)
            self.cell(0, 5, plain(f"{self.brand.name} - {self.report_title}"),
                      new_x="LMARGIN", new_y="NEXT")
            self.ln(3)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(130)
        made = "" if self.brand.white_label else "Made with WebGuild - "
        self.cell(0, 5, plain(f"{made}Page {self.page_no()}/{{nb}}"), align="C")

    # -- building blocks

    def fit(self, text: str, width: float) -> str:
        """Shorten text (with ...) to fit the width in the current font."""
        if self.get_string_width(text) <= width:
            return text
        while text and self.get_string_width(text + "...") > width:
            text = text[:-1]
        return text.rstrip() + "..."

    def heading(self, text: str, size: int = 14) -> None:
        self.ln(3)
        self.set_font("Helvetica", "B", size)
        self.set_text_color(25)
        self.multi_cell(0, size * 0.5, plain(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def para(self, text: str, size: int = 10, color: int = 50, style: str = "") -> None:
        self.set_font("Helvetica", style, size)
        self.set_text_color(color)
        self.multi_cell(0, size * 0.5, plain(text), new_x="LMARGIN", new_y="NEXT")

    def tag(self, severity: str) -> None:
        r, g, b = SEVERITY_COLORS.get(severity, SEVERITY_COLORS["info"])
        self.set_fill_color(r, g, b)
        self.set_text_color(255)
        self.set_font("Helvetica", "B", 7)
        self.cell(18, 5, severity.upper(), align="C", fill=True)
        self.set_x(self.get_x() + 2)

    def cover(self, subtitle: str, lines: list[str]) -> None:
        self.add_page()
        self.set_y(16)
        if self.brand.logo:
            try:
                self.image(io.BytesIO(self.brand.logo), x=16, y=12, h=16)
                self.set_y(32)
            except Exception:  # a broken logo must not break the report
                self.set_y(16)
        self.set_font("Helvetica", "B", 11)
        r, g, b = self.brand.color
        self.set_text_color(r, g, b)
        self.cell(0, 6, plain(self.brand.name), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)
        self.set_font("Helvetica", "B", 20)
        self.set_text_color(20)
        self.multi_cell(0, 9, plain(self.report_title), new_x="LMARGIN", new_y="NEXT")
        self.para(subtitle, 11, 80)
        self.ln(1)
        for line in lines:
            self.para(line, 9, 110)
        self.ln(2)

    def stat_boxes(self, stats: list[tuple[str, str, str]]) -> None:
        """(big value, label, small note) boxes in a row."""
        width = (self.w - 32 - 4 * (len(stats) - 1)) / len(stats)
        y = self.get_y()
        for i, (value, label, note) in enumerate(stats):
            x = 16 + i * (width + 4)
            self.set_draw_color(220)
            self.set_fill_color(247, 248, 250)
            self.rect(x, y, width, 26, "DF")
            self.set_xy(x + 3, y + 3)
            self.set_font("Helvetica", "B", 16)
            self.set_text_color(25)
            self.cell(width - 6, 8, plain(value))
            self.set_xy(x + 3, y + 12)
            self.set_font("Helvetica", "B", 8)
            self.set_text_color(70)
            self.cell(width - 6, 5, plain(label))
            self.set_xy(x + 3, y + 17)
            self.set_font("Helvetica", "", 7)
            self.set_text_color(120)
            self.cell(width - 6, 5, self.fit(plain(note), width - 6))
        self.set_y(y + 30)

    def callout(self, f: FindingRow) -> None:
        """The one problem to read first: what it is, what an attacker could do, the fix."""
        self.heading("What matters most")
        r, g, b = SEVERITY_COLORS.get(f.severity, SEVERITY_COLORS["info"])
        self.set_fill_color(r, g, b)
        self.rect(self.l_margin, self.get_y(), self.w - self.l_margin - self.r_margin, 1,
                  style="F")
        self.ln(3)
        self.tag(f.severity)
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(25)
        self.multi_cell(0, 5.5, plain(f.title), new_x="LMARGIN", new_y="NEXT")
        if f.why:
            self.para(f"Why it matters: {f.why}", 9.5, 60)
        if f.fix:
            self.para(f"How to fix: {f.fix}", 9.5, 30)
        self.ln(3)

    def small_fix(self, f: FindingRow) -> None:
        """A minor finding in one line: tag, title, and the fix, no long explanation."""
        if self.get_y() > self.h - 24:
            self.add_page()
        self.tag(f.severity)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(40)
        self.multi_cell(0, 5, plain(f.title), new_x="LMARGIN", new_y="NEXT")
        if f.fix:
            self.para(f"Fix: {f.fix}", 8.5, 90)
        self.ln(1.5)

    def problem(self, f: FindingRow) -> None:
        if self.get_y() > self.h - 50:
            self.add_page()
        self.tag(f.severity)
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(25)
        self.multi_cell(0, 5, plain(f.title), new_x="LMARGIN", new_y="NEXT")
        if f.detail:
            self.para(f.detail, 9, 60)
        if f.why:
            self.para(f"Why it matters: {f.why}", 9, 60)
        if f.fix:
            self.para(f"How to fix: {f.fix}", 9, 30)
        self.ln(3)

    def site_section(self, d: SiteData, *, detailed: bool) -> None:
        s = d.site
        if detailed:
            self.heading("Summary")
        else:
            self.heading(f"{s.name}  ({s.url})", 12)
        uptime = "-" if d.uptime_percent is None else f"{d.uptime_percent:.2f}%"
        worst = next((sev for sev in SEVERITY_ORDER
                      if any(f.severity == sev for f in d.open_problems)), None)
        self.stat_boxes([
            (d.grade_letter or "-", "Security grade", d.grade_summary),
            (uptime, "Uptime, last 30 days",
             f"{d.outages} outage{'s' if d.outages != 1 else ''}, "
             f"{format_duration(d.down_for) if d.down_for else 'no'} downtime"),
            (str(len(d.open_problems)), "Open problems",
             f"worst: {worst}" if worst else "none open"),
        ])
        if s.over_plan:
            self.para("Monitoring of this site is paused (over the plan's limit).", 9, 120)
        if not detailed:
            for f in d.open_problems[:5]:
                self.tag(f.severity)
                self.para(f.title, 9, 40)
                self.ln(1.5)
            if len(d.open_problems) > 5:
                self.para(f"... and {len(d.open_problems) - 5} more.", 9, 110)
            return
        self.para(d.grade_summary, 10, 60)
        serious = [f for f in d.open_problems if f.severity in SERIOUS]
        minor = [f for f in d.open_problems if f.severity not in SERIOUS]
        if not d.open_problems:
            self.heading("Problems to fix")
            self.para("No open problems in the latest scan. Well done.", 10, 60)
        if serious:
            self.callout(serious[0])
        if len(serious) > 1:
            self.heading("Other problems to fix")
            for f in serious[1:]:
                self.problem(f)
        if minor:
            self.heading("Smaller improvements")
            if not serious:
                self.para("Nothing urgent. These are good-practice fixes your developer can "
                          "make whenever convenient.", 9.5, 60)
            for f in minor:
                self.small_fix(f)
        if d.accepted:
            self.heading("Accepted risks")
            for f, decision in d.accepted:
                self.tag(f.severity)
                self.para(f.title, 9, 40, "B")
                note = f" Reason: {decision.note}" if decision.note else ""
                self.para(f"Accepted by {decision.decided_by} on "
                          f"{decision.decided_at:%d %b %Y}.{note}", 8, 110)
                self.ln(1)
        self.heading("Alerts in the last 30 days")
        if not d.alerts:
            self.para("No alerts.", 10, 60)
        for a in d.alerts:
            self.para(f"{a.created_at:%d %b %H:%M} UTC - {a.subject}", 9, 60)


def _done(pdf: Report) -> bytes:
    return bytes(pdf.output())


# ------------------------------------------------------------------------------ reports


async def site_pdf(db: AsyncSession, org: Organization, site: Site, now: datetime) -> bytes:
    d = await site_data(db, site, now)
    pdf = Report(brand_for(org), f"Security and uptime report: {site.name}")
    lines = [f"Website: {site.url}",
             f"Period: {now - PERIOD:%d %b %Y} to {now:%d %b %Y}",
             f"Latest security scan: "
             f"{site.last_scan_at:%d %b %Y %H:%M} UTC" if site.last_scan_at
             else "Latest security scan: not yet",
             "Ownership verified" if site.verified_at else "Ownership not verified"]
    pdf.cover(f"Prepared for {org.name} on {now:%d %B %Y}", lines)
    pdf.site_section(d, detailed=True)
    return _done(pdf)


async def incident_report_pdf(
    db: AsyncSession, org: Organization, start: datetime, end: datetime, now: datetime
) -> bytes:
    """A monthly incident summary, or a NIL return when nothing happened.

    Built for an operator who must file a monthly cybersecurity incident return (for example
    Bank of Ghana CISD para. 50, which requires a NIL report even in a quiet month). It lists
    the real incidents WebGuild saw; recoveries and purely informational alerts are left out.
    """
    incidents = list((await db.execute(
        select(Alert).where(
            Alert.org_id == org.id, Alert.created_at >= start, Alert.created_at < end,
            Alert.kind.not_in(("up", "recovered")), Alert.severity != "info")
        .order_by(Alert.created_at))).scalars().all())
    sites = {s.id: s.name for s in (await db.execute(
        select(Site).where(Site.org_id == org.id))).scalars()}
    agents = {a.id: a.name for a in (await db.execute(
        select(Agent).where(Agent.org_id == org.id))).scalars()}
    beats = {h.id: h.name for h in (await db.execute(
        select(Heartbeat).where(Heartbeat.org_id == org.id))).scalars()}

    def target(a: Alert) -> str:
        if a.site_id:
            return sites.get(a.site_id, "a website")
        if a.agent_id:
            return agents.get(a.agent_id, "a system")
        if a.heartbeat_id:
            return beats.get(a.heartbeat_id, "a scheduled job")
        return "the account"

    last_day = end - timedelta(days=1)
    pdf = Report(brand_for(org), "Monthly incident report")
    pdf.cover(f"Prepared for {org.name} on {now:%d %B %Y}",
              [f"Reporting period: {start:%d %B %Y} to {last_day:%d %B %Y}",
               f"Incidents recorded: {len(incidents)}"])

    if not incidents:
        pdf.heading("NIL return")
        pdf.para("No cybersecurity incidents or outages were recorded by WebGuild for this "
                 "reporting period.", 11, 40)
        pdf.para("This is a NIL return.", 10, 70, "B")
    else:
        serious = sum(1 for a in incidents if a.severity in ("critical", "high"))
        affected = len({a.site_id or a.agent_id or a.heartbeat_id for a in incidents})
        pdf.stat_boxes([
            (str(len(incidents)), "Incidents", "in the period"),
            (str(serious), "Critical or high", "most serious"),
            (str(affected), "Assets affected", "sites, systems or jobs"),
        ])
        pdf.heading("Incidents")
        for a in incidents:
            pdf.tag(a.severity)
            pdf.para(f"{a.created_at:%d %b %H:%M} UTC  {target(a)} - {a.subject}", 9, 40)
            pdf.ln(1)

    pdf.heading("About this report")
    pdf.para("This summary is generated automatically from your WebGuild monitoring, to help "
             "you prepare your own incident return. WebGuild is monitoring software, not a "
             "licensed assessor, and this report is not itself a regulatory submission.",
             8.5, 110)
    return _done(pdf)


async def account_pdf(db: AsyncSession, org: Organization, now: datetime) -> bytes:
    pdf = Report(brand_for(org), f"Monthly report: {org.name}")
    sites = (await db.execute(select(Site).where(Site.org_id == org.id)
                              .order_by(Site.name))).scalars().all()
    systems = (await db.execute(select(Agent).where(Agent.org_id == org.id)
                                .order_by(Agent.name))).scalars().all()
    beats = (await db.execute(select(Heartbeat).where(Heartbeat.org_id == org.id)
                              .order_by(Heartbeat.name))).scalars().all()
    pdf.cover(f"{now - PERIOD:%d %b} to {now:%d %b %Y}",
              [f"{len(sites)} website{'s' if len(sites) != 1 else ''}, "
               f"{len(systems)} system{'s' if len(systems) != 1 else ''}, "
               f"{len(beats)} heartbeat{'s' if len(beats) != 1 else ''}"])
    pdf.heading("Websites")
    if not sites:
        pdf.para("No websites yet.", 10, 60)
    for site in sites:
        pdf.site_section(await site_data(db, site, now), detailed=False)
        pdf.ln(2)
    if systems:
        pdf.heading("Systems")
        for a in systems:
            state = {"online": "Online", "offline": "Offline", "new": "Not connected"}.get(
                a.state, a.state)
            problems = "; ".join(p.get("text", "") for p in (a.issues or {}).values())
            pdf.para(f"{a.name} ({a.hostname or 'not connected'}): {state}"
                     + (f". Problems: {problems}" if problems else ""), 9, 50)
    if beats:
        pdf.heading("Scheduled jobs and apps (heartbeats)")
        for h in beats:
            last = f"last check-in {h.last_ping_at:%d %b %H:%M} UTC" if h.last_ping_at \
                else "no check-ins yet"
            pdf.para(f"{h.name}: {h.state}, runs every {pulse.label(h.period_seconds)}, "
                     f"{last}", 9, 50)
    return _done(pdf)

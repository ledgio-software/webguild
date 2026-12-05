"""Rich terminal output for scan reports."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from webguild.core.models import CheckOutcome, ScanReport, Severity, SiteReport

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def severity_badge(sev: Severity) -> Text:
    return Text(f" {sev.value.upper()} ", style=SEVERITY_STYLE[sev])


def site_panel(site: SiteReport, *, min_severity: Severity, explain: bool, verbose: bool) -> Panel:
    shown = [f for f in site.findings if f.severity.at_least(min_severity)]
    parts: list[Table | Text] = []

    if shown:
        table = Table(show_header=True, header_style="bold", box=None, expand=True, padding=(0, 1))
        table.add_column("Severity", no_wrap=True, width=10)
        table.add_column("Check", no_wrap=True, width=7, style="bold")
        table.add_column("Finding", ratio=1)
        for f in shown:
            body = Text()
            body.append(f.title, style="bold")
            body.append(f"\n{f.detail}")
            if explain and f.why:
                body.append(f"\nWhy: {f.why}", style="italic")
            if f.fix:
                body.append(f"\nFix: {f.fix}", style="green")
            table.add_row(severity_badge(f.severity), f.check_id, body)
            table.add_row("", "", "")
        parts.append(table)
    else:
        parts.append(Text("No problems found at this level.", style="green"))

    if verbose:
        checks = Table(box=None, show_header=False, padding=(0, 1))
        style = {CheckOutcome.PASSED: "green", CheckOutcome.FOUND: "yellow",
                 CheckOutcome.SKIPPED: "dim", CheckOutcome.ERROR: "bold red"}
        for run in site.checks:
            checks.add_row(Text(run.outcome.value, style=style[run.outcome]), run.check,
                           Text(run.message, style="dim"), f"{run.duration_ms} ms")
        parts.append(Text("\nChecks", style="bold"))
        parts.append(checks)
    else:
        errors = [c for c in site.checks if c.outcome is CheckOutcome.ERROR]
        for run in errors:
            parts.append(Text(f"Check '{run.check}' failed: {run.message}", style="red"))

    worst = site.worst
    border = SEVERITY_STYLE[worst].split()[-1] if worst and worst.rank >= 2 else "green"
    deep = "deep" if site.deep else "basic"
    title = f"[bold]{site.site}[/]  {site.url}  [dim]({deep}, {site.duration_ms / 1000:.1f} s)[/]"
    return Panel(Group(*parts), title=title, title_align="left", border_style=border)


def print_report(
    console: Console, report: ScanReport, *, min_severity: Severity, explain: bool, verbose: bool,
) -> None:
    for site in report.sites:
        console.print(site_panel(site, min_severity=min_severity, explain=explain,
                                 verbose=verbose))

    counts = report.count_by_severity()
    summary = Text("Summary: ", style="bold")
    for sev in reversed(list(Severity)):
        summary.append_text(severity_badge(sev))
        summary.append(f" {counts[sev]}  ")
    summary.append(f"  {len(report.sites)} site(s) in {report.duration_ms / 1000:.1f} s",
                   style="dim")
    console.print(summary)

    skipped_deep = [s.site for s in report.sites if not s.deep]
    if skipped_deep:
        console.print(
            "[dim]Deep checks (exposed files, Supabase) were skipped for: "
            f"{', '.join(skipped_deep)}. Use --deep only on sites you own.[/]"
        )

"""`webguild` command line."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from webguild import __version__
from webguild.cli.output import print_report
from webguild.core.config import (
    DEFAULT_CONFIG_PATH,
    EXAMPLE_CONFIG,
    ConfigError,
    SiteConfig,
    load_config,
)
from webguild.core.models import ScanReport, Severity
from webguild.scanner.engine import scan, select_checks

app = typer.Typer(
    name="webguild",
    help="WebGuild: security and health checks for your websites.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()
err = Console(stderr=True)

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _version(value: bool) -> None:
    if value:
        console.print(f"webguild {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True,
                                          help="Show the version and exit.")] = False,
) -> None:
    """WebGuild: security and health checks for your websites."""


def _site_name(url: str) -> str:
    host = re.sub(r"^https?://", "", url).split("/")[0]
    return host or url


@app.command("scan")
def scan_cmd(
    urls: Annotated[list[str] | None, typer.Argument(
        help="URLs to scan. Without URLs, scans the sites in the config file.")] = None,
    config: Annotated[Path | None, typer.Option(
        "--config", "-c", help=f"Config file (default {DEFAULT_CONFIG_PATH}).")] = None,
    site: Annotated[list[str] | None, typer.Option(
        "--site", "-s", help="Only scan these configured sites (by name).")] = None,
    deep: Annotated[bool, typer.Option(
        "--deep", help="Run deep checks on the given URLs. Only for sites you own.")] = False,
    yes: Annotated[bool, typer.Option(
        "--yes", "-y", help="Confirm ownership without prompting (for --deep in scripts).")
    ] = False,
    only: Annotated[list[str] | None, typer.Option(
        "--check", help="Only run these checks (name or ID, e.g. 'csp' or 'TLS-4').")] = None,
    min_severity: Annotated[Severity, typer.Option(
        "--min-severity", "-m", help="Hide findings below this level.")] = Severity.LOW,
    fail_on: Annotated[Severity | None, typer.Option(
        "--fail-on", help="Exit with code 1 if any finding is at or above this level.")] = None,
    json_out: Annotated[Path | None, typer.Option(
        "--json", help="Also write the full report as JSON to this file.")] = None,
    explain: Annotated[bool, typer.Option(
        "--explain", "-e", help="Show why each finding matters.")] = False,
    verbose: Annotated[bool, typer.Option(
        "--verbose", "-v", help="Show every check, including passed and skipped.")] = False,
) -> None:
    """Scan websites for security and availability problems."""
    try:
        cfg = load_config(config)
    except ConfigError as exc:
        err.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None

    if urls:
        if deep and not yes:
            typer.confirm(
                "Deep checks probe for secret files and database access. "
                "Do you own these sites, or have written permission to test them?",
                abort=True,
            )
        try:
            targets = [SiteConfig(name=_site_name(u), url=u, deep=deep) for u in urls]
        except ValueError as exc:
            err.print(f"[red]{exc}[/]")
            raise typer.Exit(EXIT_USAGE) from None
    else:
        targets = cfg.sites
        if site:
            names = set(site)
            targets = [s for s in targets if s.name in names]
            missing = names - {s.name for s in targets}
            if missing:
                err.print(f"[red]Unknown site(s) in config: {', '.join(sorted(missing))}[/]")
                raise typer.Exit(EXIT_USAGE)
        if not targets:
            err.print("[yellow]Nothing to scan.[/] Pass URLs, or run [bold]webguild init[/] "
                      "and list your sites in webguild.yaml.")
            raise typer.Exit(EXIT_USAGE)

    try:
        select_checks(only)
    except ValueError as exc:
        err.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None

    with console.status(f"Scanning {len(targets)} site(s)...") as status:
        done = 0

        def progress(_report: object) -> None:
            nonlocal done
            done += 1
            status.update(f"Scanning {len(targets)} site(s)... {done} done")

        report: ScanReport = asyncio.run(
            scan(targets, cfg.scanner, only=only, on_site_done=progress)
        )

    print_report(console, report, min_severity=min_severity, explain=explain, verbose=verbose)

    if json_out:
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[dim]Report written to {json_out}[/]")

    if fail_on and report.findings(fail_on):
        raise typer.Exit(EXIT_FINDINGS)


@app.command()
def init(
    path: Annotated[Path, typer.Argument(help="Where to write the config.")] = DEFAULT_CONFIG_PATH,
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Write a starter webguild.yaml."""
    if path.exists() and not force:
        err.print(f"[yellow]{path} already exists.[/] Use --force to overwrite it.")
        raise typer.Exit(EXIT_USAGE)
    path.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    console.print(f"Wrote [bold]{path}[/]. Add your sites, then run [bold]webguild scan[/].")


@app.command()
def checks() -> None:
    """List every check WebGuild runs."""
    table = Table(title="WebGuild checks", header_style="bold")
    table.add_column("Check")
    table.add_column("IDs")
    table.add_column("Deep")
    table.add_column("What it checks")
    for spec in select_checks():
        table.add_row(spec.name, ", ".join(spec.ids), "yes" if spec.deep else "",
                      spec.description)
    console.print(table)


pulse_app = typer.Typer(help="Report scheduled jobs to WebGuild Pulse.", no_args_is_help=True)
app.add_typer(pulse_app, name="pulse")


@pulse_app.command("run", context_settings={"allow_interspersed_args": False})
def pulse_run(
    url: Annotated[str, typer.Argument(help="The heartbeat's check-in URL.")],
    command: Annotated[list[str], typer.Argument(help="The job to run, after --.")],
) -> None:
    """Run a command and report its start, success or failure (with the end of its output).

    Example: webguild pulse run https://.../v1/ping/abc -- /path/to/backup.sh
    """
    import subprocess
    from collections import deque

    from webguild.pulse import Pulse

    if command and command[0] == "--":
        command = command[1:]
    if not command:
        err.print("Give the command to run after --.")
        raise typer.Exit(EXIT_USAGE)
    pulse = Pulse(url)
    pulse.start()
    tail: deque[str] = deque(maxlen=200)
    try:
        proc = subprocess.Popen(  # noqa: S603 - the user's own command, by design
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", bufsize=1)
    except OSError as exc:
        pulse.fail(f"could not start {command[0]}: {exc}")
        err.print(f"[red]Could not start {command[0]}:[/] {exc}")
        raise typer.Exit(127) from exc
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="", flush=True)  # pass the job's output through
        tail.append(line)
    code = proc.wait()
    output = "".join(tail)
    if code == 0:
        pulse.ok(output)
    else:
        pulse.fail(f"exit code {code}\n{output}")
    raise typer.Exit(code)


@pulse_app.command("ping")
def pulse_ping(
    url: Annotated[str, typer.Argument(help="The heartbeat's check-in URL.")],
    fail: Annotated[bool, typer.Option("--fail", help="Report a failure.")] = False,
    message: Annotated[str, typer.Option("--message", "-m", help="A short note.")] = "",
) -> None:
    """Check in once (success, or a failure with --fail)."""
    from webguild.pulse import Pulse

    pulse = Pulse(url)
    sent = pulse.fail(message) if fail else pulse.ok(message)
    if not sent:
        err.print("[red]The check-in did not reach WebGuild.[/]")
        raise typer.Exit(1)
    console.print("Checked in.")


if __name__ == "__main__":
    app()

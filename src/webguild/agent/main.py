"""The `webguild-agent` command."""

from __future__ import annotations

import logging
import signal
import threading
from typing import Annotated

import typer
from rich.console import Console

from webguild import __version__
from webguild.agent import service
from webguild.agent import state as agent_state
from webguild.agent.client import AgentError, enroll
from webguild.agent.collect import collect, hostname, os_name, os_version
from webguild.agent.events import EventWatch
from webguild.agent.netguard import NetGuard
from webguild.agent.runner import run
from webguild.core.agent_report import EnrollRequest

app = typer.Typer(help="WebGuild Agent: reports this machine's health to WebGuild.",
                  no_args_is_help=True, add_completion=False)
console = Console()
err = Console(stderr=True)


def _require_state() -> agent_state.State:
    st = agent_state.load()
    if st is None:
        err.print("[red]This machine is not enrolled.[/] Run [bold]webguild-agent enroll "
                  "CODE --server URL[/] with the code from the dashboard.")
        raise typer.Exit(2)
    return st


@app.command("enroll")
def enroll_cmd(
    code: Annotated[str, typer.Argument(help="The one-time code from the dashboard.")],
    server: Annotated[str, typer.Option(help="Your WebGuild address.")],
) -> None:
    """Connect this machine to your WebGuild account."""
    req = EnrollRequest(code=code, hostname=hostname(), os=os_name(), os_version=os_version(),
                        agent_version=__version__)
    try:
        res = enroll(server, req)
    except AgentError as exc:
        err.print(f"[red]Could not enrol:[/] {exc}")
        raise typer.Exit(1) from exc
    path = agent_state.save(agent_state.State(server=server.rstrip("/"), agent_id=res.agent_id,
                                              name=res.name, token=res.token,
                                              config=res.config))
    console.print(f"Enrolled as [bold]{res.name}[/]. Settings saved in {path}.")
    console.print("Next: [bold]webguild-agent install-service[/] to run it at start-up, "
                  "or [bold]webguild-agent run[/] to try it now.")


@app.command("run")
def run_cmd(verbose: Annotated[bool, typer.Option("-v", help="More logging.")] = False) -> None:
    """Report every minute until stopped (what the service runs)."""
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if not verbose:
        logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per request is noise
    st = _require_state()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    logging.getLogger("webguild.agent").info("reporting to %s as %s", st.server, st.name)
    raise typer.Exit(run(st, stop=stop))


@app.command("once")
def once_cmd() -> None:
    """Collect one report and print it (nothing is sent). Shows exactly what we send."""
    st = agent_state.load()
    report = collect(st.config if st else agent_state.AgentConfig(), net=NetGuard(),
                     events=EventWatch())
    console.print_json(report.model_dump_json())


@app.command("status")
def status_cmd() -> None:
    """Show how the agent is doing: enrolled where, last report, problems."""
    from webguild.agent.tray import describe

    status = agent_state.read_status()
    try:
        st = agent_state.load()
    except PermissionError:
        st = None  # the token file is for the service account and administrators
    if st is None and status is None:
        err.print("[red]This machine is not enrolled.[/] Run [bold]webguild-agent enroll "
                  "CODE --server URL[/] with the code from the dashboard.")
        raise typer.Exit(2)
    if st is not None:
        console.print(f"Enrolled as [bold]{st.name}[/] with {st.server}.")
        console.print(f"Watching services: {', '.join(st.config.services) or 'none'}; "
                      f"local address: {st.config.local_url or 'none'}; "
                      f"disk warning at {st.config.disk_percent}%.")
    key, line = describe(status)
    colour = {"ok": "green", "problems": "yellow", "down": "red"}.get(key, "white")
    console.print(f"Status: [{colour}]{line}[/]")
    if status and status.last_ok_at:
        console.print(f"Last report: {status.last_ok_at}")
    for problem in (status.problems if status else []):
        console.print(f"  - {problem}")


@app.command("tray")
def tray_cmd() -> None:
    """Show the status icon next to the clock (needs: pip install "webguild[tray]")."""
    try:
        from webguild.agent.tray import main
    except ImportError as exc:  # pragma: no cover
        err.print('Install the tray extras: pip install "webguild[tray]"')
        raise typer.Exit(1) from exc
    main()


@app.command("install-service")
def install_service_cmd() -> None:
    """Run the agent at start-up (needs administrator / root)."""
    _require_state()
    try:
        console.print(service.install(agent_state.home()))
    except (OSError, RuntimeError) as exc:
        err.print(f"[red]Could not install the service:[/] {exc}\n"
                  "Run this as administrator (Windows) or with sudo (Linux).")
        raise typer.Exit(1) from exc


@app.command("uninstall")
def uninstall_cmd() -> None:
    """Stop the agent, remove the service and forget the token."""
    console.print(service.uninstall())
    agent_state.remove()
    console.print("Token removed. Also remove the system in the dashboard.")


@app.command("version")
def version_cmd() -> None:
    console.print(__version__)

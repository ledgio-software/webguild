"""A small icon next to the clock showing how the agent is doing (Windows and desktops).

It only reads the agent's status file (no token, no network) and can open the dashboard.
Green: reporting, no problems. Amber: reporting, with problems. Red: not reporting.
Grey: the agent has not run yet.
"""

from __future__ import annotations

import threading
import webbrowser
from datetime import UTC, datetime, timedelta
from typing import Any

from webguild.agent.state import Status, read_status

REFRESH_SECONDS = 15
STALE_AFTER = timedelta(minutes=3)
COLORS = {"ok": (34, 160, 90), "problems": (230, 160, 20), "down": (210, 50, 50),
          "unknown": (140, 140, 140)}


def describe(status: Status | None, now: datetime | None = None) -> tuple[str, str]:
    """(colour key, one-line text) for the icon's tooltip and menu."""
    now = now or datetime.now(UTC)
    if status is None or not status.last_attempt_at:
        return "unknown", "WebGuild Agent has not run yet"
    if status.revoked:
        return "down", "Removed from the dashboard: enrol again"
    last_ok = datetime.fromisoformat(status.last_ok_at) if status.last_ok_at else None
    if last_ok is None or now - last_ok > STALE_AFTER:
        return "down", status.error or "Not reporting to WebGuild"
    if status.problems:
        n = len(status.problems)
        first = status.problems[0]
        return "problems", first if n == 1 else f"{n} problems, e.g. {first}"
    return "ok", f"{status.name or 'This machine'}: all fine"


def _image(color: tuple[int, int, int]) -> Any:
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((4, 4, 60, 60), fill=(*color, 255), outline=(255, 255, 255, 255), width=4)
    draw.rectangle((26, 18, 38, 40), fill=(255, 255, 255, 255))  # an exclamation-style mark
    draw.ellipse((26, 44, 38, 56), fill=(255, 255, 255, 255))
    return img


def main() -> None:  # pragma: no cover - needs a desktop
    import pystray

    stop = threading.Event()
    state = {"status": read_status()}

    def text() -> str:
        return describe(state["status"])[1][:120]

    def open_dashboard(_icon: Any, _item: Any) -> None:
        if (s := state["status"]) and s.dashboard_url:
            webbrowser.open(s.dashboard_url)

    def quit_(icon: Any, _item: Any) -> None:
        stop.set()
        icon.stop()

    key, _ = describe(state["status"])
    menu = pystray.Menu(
        pystray.MenuItem(lambda _i: text(), None, enabled=False),
        pystray.MenuItem("Open dashboard", open_dashboard, default=True),
        pystray.MenuItem("Quit", quit_),
    )
    icon = pystray.Icon("webguild-agent", _image(COLORS[key]), "WebGuild Agent", menu=menu)

    def refresh() -> None:
        while not stop.wait(REFRESH_SECONDS):
            state["status"] = read_status()
            key, line = describe(state["status"])
            icon.icon = _image(COLORS[key])
            icon.title = f"WebGuild: {line}"[:120]
            icon.update_menu()

    threading.Thread(target=refresh, daemon=True).start()
    key, line = describe(state["status"])
    icon.title = f"WebGuild: {line}"[:120]
    icon.run()

"""Build the stand-alone agent: one program that needs no Python on the customer's machine.

    python packaging/build_agent.py            # dist/agent/webguild-agent(.exe)
    python packaging/build_agent.py --tray     # also webguild-agent-tray.exe (Windows)

Needs: pip install pyinstaller -e ".[agent,tray]". Build on each system you ship for
(Windows builds Windows programs, Linux builds Linux ones); CI does both, see
.github/workflows/agent.yml.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "packaging" / "agent"
DIST = ROOT / "dist" / "agent"
BUILD = ROOT / "build" / "agent"

# Only what the agent uses; the cloud, scanner and their libraries stay out.
EXCLUDES = ["webguild.cloud", "webguild.scanner", "fastapi", "starlette", "sqlalchemy",
            "uvicorn", "jinja2", "alembic", "aiosqlite", "asyncpg", "dns", "tldextract",
            "cryptography", "pytest", "tkinter"]


def pyinstaller(script: Path, name: str, *, windowed: bool) -> None:
    args = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile",
            "--name", name, "--distpath", str(DIST), "--workpath", str(BUILD),
            "--specpath", str(BUILD), "--collect-submodules", "webguild.agent"]
    args += [arg for mod in EXCLUDES for arg in ("--exclude-module", mod)]
    if windowed:
        args.append("--windowed")
    else:  # the background agent never draws the icon
        args += ["--exclude-module", "PIL", "--exclude-module", "pystray"]
    args.append(str(script))
    subprocess.run(args, check=True, cwd=ROOT)  # noqa: S603


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tray", action="store_true", help="also build the tray icon")
    opts = parser.parse_args()
    pyinstaller(HERE / "webguild_agent.py", "webguild-agent", windowed=False)
    if opts.tray:
        pyinstaller(HERE / "webguild_agent_tray.py", "webguild-agent-tray", windowed=True)
    for f in sorted(DIST.iterdir()):
        print(f"{f}  {f.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()

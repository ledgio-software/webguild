"""Entry point for the stand-alone webguild-agent program (built with PyInstaller)."""

from webguild.agent.main import app

if __name__ == "__main__":
    app(prog_name="webguild-agent")

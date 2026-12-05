from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from webguild.cli.main import app
from webguild.core.config import ConfigError, load_config

runner = CliRunner()


def test_checks_lists_everything() -> None:
    result = runner.invoke(app, ["checks"])
    assert result.exit_code == 0
    for name in ("availability", "certificate", "csp", "exposed-files", "supabase"):
        assert name in result.output


def test_init_writes_valid_config(tmp_path: Path) -> None:
    path = tmp_path / "webguild.yaml"
    assert runner.invoke(app, ["init", str(path)]).exit_code == 0
    assert load_config(path).sites[0].name == "my-site"
    assert runner.invoke(app, ["init", str(path)]).exit_code == 2  # no overwrite


def test_scan_with_nothing_to_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert runner.invoke(app, ["scan"]).exit_code == 2


def test_unknown_check_is_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "https://example.com", "--check", "nope"])
    assert result.exit_code == 2


def test_deep_requires_confirmation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "https://example.com", "--deep"], input="n\n")
    assert result.exit_code != 0
    assert "Aborted" in result.output


def test_config_env_expansion_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHOP_URL", "shop.example.com")
    path = tmp_path / "c.yaml"
    path.write_text("sites:\n  - name: shop\n    url: ${SHOP_URL}\n", encoding="utf-8")
    assert load_config(path).sites[0].url == "https://shop.example.com"

    path.write_text("sites:\n  - name: a\n    url: x.com\n  - name: a\n    url: y.com\n",
                    encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate"):
        load_config(path)

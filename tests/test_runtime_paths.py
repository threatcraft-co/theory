"""Every command must read and write under THEORY_HOME, not the working directory.

--update-bundles used to download into ./.cache while the collectors read
from THEORY_HOME (or the per-user cache), so an installed THEORY refreshed
files it never looked at. diff, coverage-gap, sigma-skeleton and the web
server had the same split for saved output.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import theory._cli as cli


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("THEORY_HOME", str(root))
    monkeypatch.chdir(elsewhere)
    return root


def test_update_bundles_writes_where_collectors_read(home, monkeypatch):
    written: list[Path] = []

    def fake_download(url, dest, **kwargs):
        written.append(Path(dest))
        return 1, {"values": [], "vulnerabilities": []}

    monkeypatch.setattr("theory._net.download_json", fake_download)
    cli.cmd_update_bundles()

    assert {p.relative_to(home / ".cache").as_posix() for p in written} == {
        "enterprise-attack.json",
        "misp_galaxy/threat-actor.json",
        "cisa_kev/known_exploited_vulnerabilities.json",
    }
    assert list(Path.cwd().iterdir()) == []


def test_diff_reads_saved_profiles_from_home(home, capsys):
    dossiers = home / "output" / "dossiers"
    dossiers.mkdir(parents=True)
    for name in ("apt28.previous.json", "apt28.json"):
        (dossiers / name).write_text(json.dumps({"actor_name": "APT28", "techniques": []}))
    with pytest.raises(SystemExit) as exit_info:
        cli.cmd_diff(["--actor", "APT28"])
    assert exit_info.value.code == 0
    assert "No saved profile found" not in capsys.readouterr().out


def test_coverage_gap_report_is_saved_in_home(home, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    profile = {"actor_name": "APT28", "techniques": [{"technique_id": "T1003", "name": "x"}]}
    cli._output_coverage_gap(profile, str(rules), save=True)
    assert (home / "output" / "dossiers" / "apt28_coverage_gap.md").is_file()
    assert list(Path.cwd().iterdir()) == []


def test_web_pipeline_looks_in_home(home):
    pytest.importorskip("fastapi")
    from server.pipeline import _dossier_root
    assert _dossier_root() == home / "output" / "dossiers"

"""`theory setup`: reports what is missing, and changes only what was agreed to."""

from __future__ import annotations

import builtins
import os
import stat
import subprocess
from importlib.metadata import version
from pathlib import Path

import pytest

from theory import bundles, keys, setup_cli
from theory._net import DownloadError
from theory.sources import SOURCES

REPO = Path(__file__).resolve().parent.parent
SECRET = "k3y-that-must-never-be-printed"


@pytest.fixture
def clone(tmp_path, monkeypatch):
    """An empty THEORY folder with nothing downloaded and no keychain access."""
    root = tmp_path / "clone"
    (root / "collectors").mkdir(parents=True)
    (root / "pyproject.toml").touch()
    monkeypatch.setattr(setup_cli, "ROOT", root)
    monkeypatch.chdir(root)
    monkeypatch.delenv("THEORY_HOME", raising=False)
    monkeypatch.setattr(setup_cli, "_git", lambda report: True)
    monkeypatch.setattr("collectors.intelligence_synthesizer.load_provider", lambda: None)
    return root


@pytest.fixture
def saved(monkeypatch):
    """A working keychain, as a dict."""
    items: dict[str, str] = {}
    monkeypatch.setattr(keys, "keychain_available", lambda: True)
    monkeypatch.setattr(keys, "keychain_name", lambda: "test keychain")
    monkeypatch.setattr(keys, "stored", lambda: sorted(items))
    monkeypatch.setattr(keys, "store", items.__setitem__)
    return items


@pytest.fixture
def data(clone, monkeypatch):
    """Five downloads that write a file. Returns the names that were fetched."""
    fetched: list[str] = []

    def item(name: str, path: Path, **kwargs) -> setup_cli.Data:
        def fetch() -> bool:
            fetched.append(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            return True
        return setup_cli.Data(name, "for tests", "1 MB", path, fetch, **kwargs)

    cache = clone / ".cache"
    items = [item("attack", cache / "enterprise-attack.json", required=True)]
    items += [item(name, cache / name) for name in ("misp", "kev", "sigma", "yara")]
    monkeypatch.setattr(setup_cli, "_all_data", lambda: items)
    return fetched


@pytest.fixture
def person(monkeypatch):
    """Someone at a terminal. `answer` maps part of a question to a reply."""
    replies: dict[str, str] = {}
    pasted: list[str] = []

    def reply(question: str) -> str:
        return next((text for part, text in replies.items() if part in question), "n")

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", reply)
    monkeypatch.setattr("getpass.getpass", lambda prompt: pasted.pop(0) if pasted else "")
    return replies, pasted


def files_in(folder: Path) -> set[str]:
    return {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}


@pytest.mark.parametrize("args", [["--check"], []])
def test_changes_nothing_when_only_checking_or_nobody_can_answer(clone, saved, data, args, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: args == ["--check"], raising=False)
    monkeypatch.setattr(builtins, "input", lambda question: pytest.fail(f"asked: {question}"))
    before = files_in(clone)
    assert setup_cli.main(args) == 1
    assert files_in(clone) == before and not data and not saved
    out = capsys.readouterr().out
    assert "✗ attack is missing" in out.split("Still needed")[1]


def test_downloads_only_what_was_agreed_to(clone, saved, data, person):
    person[0].update({"attack is missing": "", "kev is missing": "y", "Which one": "off"})
    assert setup_cli.main([]) == 0
    assert data == ["attack", "kev"]
    data.clear()
    assert setup_cli.main([]) == 0
    assert data == [], "present data was downloaded again"


def test_a_failed_download_is_reported(clone, monkeypatch, saved, person, capsys):
    def fail(*args, **kwargs):
        raise DownloadError("no network")

    monkeypatch.setattr("theory._net.download_json", fail)
    person[0].update({"ATT&CK is missing": "y", "Which one": ""})
    assert setup_cli.main([]) == 1
    out = capsys.readouterr().out
    assert "no network" in out and "✗ MITRE ATT&CK is missing" in out.split("Still needed")[1]


def test_keys_are_saved_skipped_and_never_printed(clone, saved, data, person, capsys):
    replies, pasted = person
    replies.update({"attack is missing": "y", "Which one": "", "Add missing keys": "y"})
    # OTX gets a pasted line first, then the key. abuse.ch is skipped. AbuseIPDB is set.
    pasted += [f"OTX_API_KEY={SECRET}", f"theory keys set {SECRET}", f" {SECRET} ", "", SECRET]
    assert setup_cli.main([]) == 0
    assert saved == {"OTX_API_KEY": SECRET, "ABUSEIPDB_API_KEY": SECRET}
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err
    assert "ABUSECH_API_KEY" in captured.out.split("Optional, not set up")[1]


def test_paid_ai_keys_are_offered_only_when_cloud_ai_was_chosen(clone, saved, data, person):
    replies, pasted = person
    others = len(setup_cli.KEYS) - len(setup_cli.CLOUD_KEYS)
    replies.update({"Which one": "local", "Add missing keys": "y"})
    pasted += [""] * others + [SECRET]
    setup_cli.main([])
    assert not saved
    (clone / ".env").unlink()
    os.environ.pop("THEORY_LLM"), os.environ.pop("THEORY_LLM_PROVIDER")
    replies.update({"Which one": "cloud", "Whose": "openai"})
    pasted[:] = [""] * others + [SECRET]
    setup_cli.main([])
    assert list(saved) == ["OPENAI_API_KEY"]


def test_settings_file_is_private_holds_no_keys_and_is_never_replaced(clone, saved, data, person):
    person[0].update({"Which one": "off"})
    setup_cli.main([])
    path = clone / ".env"
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    values = keys.read_env_file(path)
    assert values == {"THEORY_LLM": "off", "THEORY_LLM_PROVIDER": ""}
    assert not any(keys.is_secret(name) for name in values)

    path.write_text("THEORY_LLM=local\n")
    setup_cli.main([])
    assert path.read_text() == "THEORY_LLM=local\n"


def test_stopping_half_way_keeps_what_was_done(clone, saved, data, person, monkeypatch):
    def reply(question):
        if "attack" in question:
            return "y"
        raise KeyboardInterrupt

    monkeypatch.setattr(builtins, "input", reply)
    assert setup_cli.main([]) == 130
    assert (clone / ".cache" / "enterprise-attack.json").is_file()


def test_every_known_key_is_explained():
    unused = {s.key_env for s in SOURCES if s.unavailable}      # not worth asking anyone for
    assert {info.name for info in setup_cli.KEYS} == set(keys.KNOWN) - unused
    assert all(info.url.startswith("https://") for info in setup_cli.KEYS)


def test_packages_are_compared_with_the_lock():
    lock = (
        f"packaging=={version('packaging')} \\\n    --hash=sha256:00\n    # via pytest\n"
        "pytest==0.0.1 \\\n    --hash=sha256:00\n"
        "no-such-package-here==1.0 \\\n    --hash=sha256:00\n"
        "also-not-here==1.0 ; python_full_version < '3' \\\n    --hash=sha256:00\n"
    )
    absent, different = setup_cli._compare_packages(lock)
    assert absent == ["no-such-package-here"]
    assert different == [f"pytest {version('pytest')}"]
    setup_cli._compare_packages((REPO / "requirements" / "app.lock").read_text())   # parses


def test_missing_attack_data_names_the_command(clone, caplog):
    from collectors import mitre_attack

    assert "theory --update-bundles" in bundles.attack_missing()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(mitre_attack, "BUNDLE_PATH", clone / "none.json")
        patch.setattr(mitre_attack, "_ATTACKCTI_AVAILABLE", False)
        assert mitre_attack.MitreAttackCollector().collect("APT28") is None
    assert "theory --update-bundles" in caplog.text and "attackcti" not in caplog.text

    bundles.ATTACK.path.parent.mkdir()
    bundles.ATTACK.path.touch()
    assert bundles.attack_missing() == ""


@pytest.mark.parametrize("found", [True, False])
def test_the_browser_is_told_too(clone, monkeypatch, found):
    from server import pipeline
    from theory import _cli

    monkeypatch.setattr(_cli, "run", lambda **kwargs: {"actor_name": "APT28"} if found else None)
    events = {}
    pipeline.run_pipeline("APT28", {"sources": ["mitre"]}, lambda name, event: events.update({name: event}))
    message = events["complete"]["warning"] if found else events["error"]["message"]
    assert "theory --update-bundles" in message


@pytest.mark.skipif(os.name == "nt", reason="setup.sh is for macOS and Linux")
def test_setup_script_checks_without_installing(tmp_path):
    script = tmp_path / "setup.sh"
    script.write_bytes((REPO / "setup.sh").read_bytes())
    for args, code in (["--check"], 1), (["--unknown"], 1), (["--help"], 0):
        assert subprocess.run(["bash", script, *args], capture_output=True).returncode == code
    assert files_in(tmp_path) == {"setup.sh"}

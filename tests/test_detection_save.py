"""Saving a proven rule and its evidence to a local Git repository."""

from __future__ import annotations

import hashlib
import json
import subprocess

import pytest

pytest.importorskip("sigma", reason="needs the [detect] extra")
pytest.importorskip("re2", reason="needs the [detect] extra")

import yaml  # noqa: E402

from theory import detection_cli  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PUBLIC_ID = "11111111-1111-4111-8111-111111111111"
OWN_ID = "22222222-2222-4222-8222-222222222222"
TECHNIQUE = "T1059.001"
BRANCH = "theory/t1059.001-good"


def _rule(rule_id=PUBLIC_ID, **changes):
    return {
        "title": "Evil runs", "id": rule_id, "status": "test", "level": "high", "author": "A. Writer",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image|endswith": r"\evil.exe"}, "condition": "selection"},
        "tags": ["attack.t1059.001"], **changes,
    }


def _git(folder, *args):
    return subprocess.run(
        ["git", *args], cwd=folder, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def library(tmp_path):
    root = tmp_path / "sigma-repo"
    (root / "rules").mkdir(parents=True)
    (root / "rules" / "good.yml").write_text("# kept as is\n" + yaml.safe_dump(_rule()))
    sample = root / "regression_data" / "rules" / "good"
    sample.mkdir(parents=True)
    (sample / "info.yml").write_text(yaml.safe_dump({"rule_metadata": [{"id": PUBLIC_ID}]}))
    (sample / f"{PUBLIC_ID}.json").write_text(json.dumps({"Event": {
        "System": {"EventID": 1, "Channel": SYSMON},
        "EventData": {"Image": "C:\\```\x1b[2J\\evil.exe", "Unrelated": "private"},
    }}))
    return root


@pytest.fixture
def repo(tmp_path, monkeypatch):
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "Tester")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "tester@example.invalid")
    folder = tmp_path / "detections"
    folder.mkdir()
    _git(folder, "init", "-q", "-b", "main")
    (folder / "notes.txt").write_text("one\n")
    _git(folder, "add", ".")
    _git(folder, "commit", "-q", "-m", "start")
    return folder


@pytest.fixture
def save(monkeypatch, library, repo):
    from collectors import sigma_rules
    from theory import _cli
    monkeypatch.setattr(sigma_rules, "SIGMA_REPO_PATH", library)
    monkeypatch.setattr(sigma_rules.SigmaCollector, "_ensure_repo", lambda self: True)
    monkeypatch.setattr(_cli, "_collect_and_map", lambda actor, sources: {
        "actor_name": actor,
        "techniques": [{"technique_id": t, "technique_name": "Name", "sources": ["mitre_attack"]}
                       for t in (TECHNIQUE, "T1003")],
    })

    def run(*extra, technique=TECHNIQUE, target=repo, actor="APT28"):
        return detection_cli.main(
            ["save-rule", "--actor", actor, "--technique", technique, "--repo", str(target), *extra])
    return run


def test_saves_the_rule_unchanged_with_evidence(save, repo, library):
    assert save() == 0
    assert _git(repo, "diff", "--name-status", "main", BRANCH).split() == [
        "A", "evidence/good.md", "A", "rules/good.yml"]
    original = (library / "rules" / "good.yml").read_bytes()
    stored = subprocess.run(
        ["git", "show", f"{BRANCH}:rules/good.yml"], cwd=repo, check=True, capture_output=True).stdout
    assert stored == original
    evidence = _git(repo, "show", f"{BRANCH}:evidence/good.md")
    for expected in ("APT28", TECHNIQUE, "A. Writer", "Detection Rule License 1.1", "fired on 1 of 1",
                     hashlib.sha256(original).hexdigest(), "What this does not show"):
        assert expected in evidence
    assert "private" not in evidence             # only fields the rule looks at


def test_work_in_progress_is_untouched(save, repo):
    (repo / "notes.txt").write_text("two\n")
    (repo / "staged.txt").write_text("x\n")
    _git(repo, "add", "staged.txt")
    before = _git(repo, "status", "--porcelain=v2", "--branch")
    assert save() == 0
    assert _git(repo, "status", "--porcelain=v2", "--branch") == before
    assert not (repo / "rules").exists()


def test_recorded_text_cannot_break_out_of_its_block(save, repo):
    save()
    evidence = _git(repo, "show", f"{BRANCH}:evidence/good.md")
    assert "\x1b" not in evidence
    assert "````json" in evidence


def test_names_are_shown_as_literal_text(save, repo):
    assert save(actor="<img src=x> [a](http://b)\n# h") == 0
    evidence = _git(repo, "show", f"{BRANCH}:evidence/good.md")
    assert "<img" not in evidence.replace("\\<", "")
    assert "[a](" not in evidence.replace("\\[", "")
    assert "\n# h" not in evidence


def test_hooks_in_the_repository_do_not_run(save, repo, tmp_path):
    marker = tmp_path / "ran"
    for name in ("reference-transaction", "pre-commit", "post-commit"):
        hook = repo / ".git" / "hooks" / name
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        hook.chmod(0o755)
    assert save() == 0
    assert not marker.exists()


def test_inherited_git_variables_do_not_redirect_the_commit(save, repo, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    assert save() == 0
    monkeypatch.delenv("GIT_DIR")
    assert _git(other, "branch", "--list", "theory/*") == ""
    assert _git(repo, "branch", "--list", "theory/*") != ""


def test_works_in_a_repository_with_no_commits(save, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    _git(empty, "init", "-q")
    assert save(target=empty) == 0
    assert _git(empty, "rev-list", "--count", BRANCH) == "1"


def test_a_second_save_changes_nothing(save, repo, capsys):
    save()
    first = _git(repo, "rev-parse", BRANCH)
    assert save() == 2
    assert "already exists" in capsys.readouterr().err
    assert _git(repo, "rev-parse", BRANCH) == first


def test_a_rule_already_in_the_repository_is_refused(save, repo, capsys):
    (repo / "elsewhere.yml").write_text(yaml.safe_dump(_rule()))
    assert save() == 2
    assert "already in the repository: elsewhere.yml" in capsys.readouterr().err


def test_an_existing_file_is_not_replaced(save, repo, capsys):
    (repo / "rules").mkdir()
    (repo / "rules" / "good.yml").write_text(yaml.safe_dump(_rule(OWN_ID)))
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "mine")
    assert save() == 2
    assert "rules/good.yml already exists" in capsys.readouterr().err


def test_own_rule_is_saved_without_sigmahq_credit(save, repo, tmp_path):
    own = tmp_path / "My Rule; rm -rf.yml"
    own.write_text(yaml.safe_dump(_rule(OWN_ID)))
    assert save("--rule", str(own)) == 0
    evidence = _git(repo, "show", "theory/t1059.001-my_rule_rm_rf:evidence/my_rule_rm_rf.md")
    assert "Licence" not in evidence


@pytest.mark.parametrize("changes", [
    {"detection": {"s": {"Image": "other"}, "condition": "s"}},       # silent
    {"tags": ["attack.t1003"]},                                       # another technique
    {"detection": {"s": {"Image|nonsense": "x"}, "condition": "s"}},  # invalid
])
def test_an_unproven_rule_is_refused(save, repo, tmp_path, capsys, changes):
    own = tmp_path / "own.yml"
    own.write_text(yaml.safe_dump(_rule(OWN_ID, **changes)))
    assert save("--rule", str(own)) == 2
    assert "not proven" in capsys.readouterr().err
    assert _git(repo, "branch", "--list", "theory/*") == ""


def test_clear_refusals(save, tmp_path, capsys):
    assert save(technique="T9999") == 2
    assert "not a known technique" in capsys.readouterr().err
    assert save(technique="T1003") == 2
    assert "No public rule is proven" in capsys.readouterr().err
    assert save(target=tmp_path) == 2
    assert "not a Git repository" in capsys.readouterr().err

"""Offline rule testing: evaluator, recordings, coverage stages, commands.

Every rule and event here is made up for the test. None is copied from SigmaHQ.
"""

from __future__ import annotations

import json
import time

import pytest

pytest.importorskip("sigma", reason="needs the [detect] extra")
pytest.importorskip("re2", reason="needs the [detect] extra")

import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

from theory import detection_cli  # noqa: E402
from theory.detection import coverage as cov  # noqa: E402
from theory.detection.evaluate import Unsupported, applies_to, fires  # noqa: E402
from theory.detection.recordings import _json_documents, flatten  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
RULE_ID = "11111111-1111-4111-8111-111111111111"


def _document(detection, logsource=None, tags=("attack.t1059.001",), **extra):
    return {
        "title": "Test rule", "id": RULE_ID, "status": "test", "level": "high",
        "logsource": logsource or {"product": "windows", "category": "process_creation"},
        "detection": detection, "tags": list(tags), **extra,
    }


def _fires(selection, event, condition="selection", **more):
    rule = SigmaRule.from_dict(_document({"selection": selection, "condition": condition, **more}))
    return fires(rule, event)


# ── Evaluator ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("selection, event, expected", [
    ({"Image|endswith": r"\evil.exe"}, {"Image": r"C:\Temp\EVIL.EXE"}, True),
    ({"Image|endswith": r"\evil.exe"}, {"Image": r"C:\Temp\evil.exe.txt"}, False),
    ({"Image|startswith": "C:"}, {"Image": r"C:\a"}, True),
    ({"CommandLine|contains": "a.b"}, {"CommandLine": "xaXbx"}, False),   # a dot is a dot
    ({"CommandLine|contains": "one"}, {"CommandLine": "zero\none\ntwo"}, True),
    ({"CommandLine|contains|all": ["one", "two"]}, {"CommandLine": "one"}, False),
    ({"CommandLine|contains|all": ["one", "two"]}, {"CommandLine": "two one"}, True),
    ({"CommandLine|contains|cased": "ABC"}, {"CommandLine": "abc"}, False),
    ({"CommandLine|re": "^a+$"}, {"CommandLine": "aaa"}, True),
    ({"CommandLine": "a?c*"}, {"CommandLine": "abcdef"}, True),
    ({"Port": 443}, {"Port": "443"}, True),
    ({"Port": 443}, {"Port": "4430"}, False),
    ({"Size|gte": 10}, {"Size": "10"}, True),
    ({"Size|lt": 10}, {"Size": "not a number"}, False),
    ({"Ip|cidr": "10.0.0.0/8"}, {"Ip": "10.1.2.3"}, True),
    ({"Ip|cidr": "10.0.0.0/8"}, {"Ip": "junk"}, False),
    ({"User": None}, {}, True),
    ({"User|exists": True}, {}, False),
    ({"A|fieldref": "B"}, {"A": "x", "B": "X"}, True),
    ({"A|fieldref": "B"}, {"A": "x"}, False),
    (["needle"], {"Data": "hay needle hay"}, True),
    (["needle"], {"Data": "hay"}, False),
])
def test_matching(selection, event, expected):
    assert _fires(selection, event) is expected


def test_a_missing_field_does_not_satisfy_a_wildcard():
    assert not _fires({"Image": "*"}, {"CommandLine": "x"})


def test_filters_are_applied():
    condition = "selection and not filter"
    known_good = {"User": "SYSTEM"}
    assert _fires({"A": "x"}, {"A": "x", "User": "bob"}, condition, filter=known_good)
    assert not _fires({"A": "x"}, {"A": "x", "User": "system"}, condition, filter=known_good)


def test_an_undecidable_part_is_never_reported_as_a_match():
    # The first branch matches. The second holds a placeholder nobody filled in.
    with pytest.raises(Unsupported):
        _fires({"A": "x"}, {"A": "x", "B": "y"}, "selection or other", other={"B|expand": "%unset%"})


def test_a_hostile_pattern_cannot_hang():
    started = time.monotonic()
    assert not _fires({"A|re": "^(a+)+$"}, {"A": "a" * 5_000 + "!"})
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("source, event, expected", [
    ({"product": "windows", "category": "process_creation"}, {"Channel": SYSMON, "EventID": 1}, True),
    ({"product": "windows", "category": "process_creation"}, {"Channel": SYSMON, "EventID": 3}, False),
    ({"product": "windows", "category": "process_creation"}, {"Channel": "Security", "EventID": 1}, False),
    ({"product": "windows", "service": "security"}, {"Channel": "Security"}, True),
    ({"product": "windows", "service": "security"}, {"Channel": "System"}, False),
    ({"product": "windows"}, {"Channel": "System"}, True),
])
def test_log_source(source, event, expected):
    rule = SigmaRule.from_dict(_document({"s": {"A": "x"}, "condition": "s"}, source))
    assert applies_to(rule, event) is expected


@pytest.mark.parametrize("source", [
    {"product": "linux", "category": "process_creation"},
    {"product": "windows", "category": "made_up"},
    {"product": "windows", "service": "made_up"},
])
def test_unknown_log_sources_are_unsupported(source):
    rule = SigmaRule.from_dict(_document({"s": {"A": "x"}, "condition": "s"}, source))
    with pytest.raises(Unsupported):
        applies_to(rule, {"Channel": SYSMON, "EventID": 1})


# ── Recordings ───────────────────────────────────────────────────────────────

def _event(event_id=1, channel=SYSMON, **data):
    return {"Event": {"System": {"EventID": event_id, "Channel": channel}, "EventData": data}}


def test_flatten_event_shapes():
    assert flatten(_event(Image="x")) == {"EventID": 1, "Channel": SYSMON, "Image": "x"}
    named = {"Event": {
        "System": {"Provider": {"#attributes": {"Name": "P"}}, "EventID": {"#text": 7}},
        "EventData": {"Data": [{"#attributes": {"Name": "Image"}, "#text": "x"}, "loose"]},
    }}
    assert flatten(named) == {"Provider_Name": "P", "EventID": 7, "Image": "x", "Data": "loose"}
    user_data = {"Event": {"System": {}, "UserData": {"Thing": {"A": "1"}}}}
    assert flatten(user_data) == {"A": "1"}


def test_field_names_with_spaces_match_the_names_rules_use():
    assert flatten(_event(**{"New Value": "x"}))["NewValue"] == "x"


@pytest.mark.parametrize("text", ['[{"a":1},{"a":2}]', '{"a":1}\n{"a":2}', '{"a":1}{"a":2}'])
def test_json_layouts(text):
    assert list(_json_documents(text)) == [{"a": 1}, {"a": 2}]


# ── Coverage ─────────────────────────────────────────────────────────────────

@pytest.fixture
def repo(tmp_path):
    """A tiny SigmaHQ-shaped library: one rule with a recording it fires on."""
    root = tmp_path / "sigma-repo"
    rules = root / "rules" / "windows"
    rules.mkdir(parents=True)
    detection = {"selection": {"Image|endswith": r"\evil.exe"}, "condition": "selection"}
    (rules / "good.yml").write_text(yaml.safe_dump(_document(detection)))
    sample = root / "regression_data" / "rules" / "windows" / "good"
    sample.mkdir(parents=True)
    (sample / "info.yml").write_text(yaml.safe_dump({"rule_metadata": [{"id": RULE_ID}]}))
    (sample / f"{RULE_ID}.json").write_text(json.dumps(_event(Image=r"C:\evil.exe")))
    return root


@pytest.fixture
def mine(tmp_path):
    folder = tmp_path / "mine"
    folder.mkdir()

    def write(name, detection, **options):
        (folder / name).write_text(yaml.safe_dump(_document(detection, **options)))
        return folder
    write.folder = folder
    return write


def _outcomes(folder, repo):
    _rules, recordings = cov.load_library(repo)
    return {r.path: r.outcome for r in cov.test_rules(cov.load_rules(folder), recordings)}


def test_rule_outcomes(repo, mine):
    match = {"s": {"Image|contains": "evil"}, "condition": "s"}
    mine("proven.yml", match)
    mine("silent.yml", {"s": {"Image": "other"}, "condition": "s"})
    mine("untested.yml", match, tags=["attack.t1003"])
    mine("untagged.yml", match, tags=[])
    mine("unsupported.yml", match, logsource={"product": "linux", "category": "process_creation"})
    mine("lookaround.yml", {"s": {"Image|re": "(?=e)evil"}, "condition": "s"})
    mine("invalid.yml", {"s": {"Image|nonsense": "x"}, "condition": "s"})
    (mine.folder / "broken.yml").write_text("a: [")
    (mine.folder / "pipeline.yml").write_text("steps: []")
    assert _outcomes(mine.folder, repo) == {
        "proven.yml": "proven", "silent.yml": "silent", "untested.yml": "untested",
        "untagged.yml": "untested", "unsupported.yml": "unsupported",
        "lookaround.yml": "unsupported",
        "invalid.yml": "invalid", "broken.yml": "invalid",
    }


def test_a_yaml_alias_bomb_is_refused(repo, mine):
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * 10) + "]" for i in range(1, 9)]
    (mine.folder / "bomb.yml").write_text("\n".join(lines) + "\ndetection: *a8\n")
    started = time.monotonic()
    assert _outcomes(mine.folder, repo) == {"bomb.yml": "invalid"}
    assert time.monotonic() - started < 5


def test_stages_and_suggestion(repo, mine):
    library, recordings = cov.load_library(repo)
    cov.test_rules(library, recordings)
    techniques = [
        {"technique_id": "T1059.001", "technique_name": "PowerShell"},
        {"technique_id": "T1059.001"},     # repeated: counted once
        {"technique_id": "T1003"},
    ]

    def stages(rules):
        items = cov.cover(techniques, cov.test_rules(rules, recordings), library)
        return {i.technique_id: (i.stage, bool(i.suggestion)) for i in items}

    assert stages([]) == {"T1059.001": ("none", True), "T1003": ("none", False)}
    folder = mine("a.yml", {"s": {"Image": "other"}, "condition": "s"})
    assert stages(cov.load_rules(folder))["T1059.001"] == ("exists", True)
    mine("b.yml", {"s": {"Image|contains": "evil"}, "condition": "s"})
    assert stages(cov.load_rules(folder))["T1059.001"] == ("proven", False)


def test_an_invalid_rule_does_not_count_as_existing(mine):
    folder = mine("bad.yml", {"s": {"Image|nonsense": "x"}, "condition": "s"})
    [item] = cov.cover([{"technique_id": "T1059.001"}], cov.load_rules(folder))
    assert item.stage == "none"


# ── Commands ─────────────────────────────────────────────────────────────────

@pytest.fixture
def cli(monkeypatch, repo):
    from collectors import sigma_rules
    from theory import _cli
    monkeypatch.setattr(sigma_rules, "SIGMA_REPO_PATH", repo)
    monkeypatch.setattr(sigma_rules.SigmaCollector, "_ensure_repo", lambda self: True)
    monkeypatch.setattr(_cli, "_collect_and_map", lambda actor, sources: {
        "actor_name": actor, "techniques": [{"technique_id": "T1059.001", "technique_name": "PowerShell"}],
    } if actor == "APT28" else None)
    return detection_cli.main


def test_coverage_command(cli, mine, capsys):
    folder = mine("a.yml", {"s": {"Image": "other"}, "condition": "s"})
    assert cli(["coverage", "--actor", "APT28", "--rules", str(folder), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"] == {"techniques": 1, "proven": 0, "exists": 1, "none": 0, "closable": 1}
    assert out["techniques"][0]["suggestion"]["path"] == "rules/windows/good.yml"


def test_public_rules_are_not_presented_as_the_users(cli, capsys):
    assert cli(["coverage", "--actor", "APT28"]) == 0
    out = capsys.readouterr().out
    assert "not the ones you run" in out
    assert "your rules" not in out


def test_unknown_actor_and_missing_path_exit_2(cli, tmp_path):
    assert cli(["coverage", "--actor", "nobody"]) == 2
    assert cli(["test-rules", str(tmp_path / "absent")]) == 2


def test_strict_fails_only_on_bad_rules(cli, mine):
    folder = mine("ok.yml", {"s": {"Image|contains": "evil"}, "condition": "s"})
    assert cli(["test-rules", str(folder), "--strict"]) == 0
    mine("silent.yml", {"s": {"Image": "other"}, "condition": "s"})
    assert cli(["test-rules", str(folder)]) == 0
    assert cli(["test-rules", str(folder), "--strict"]) == 1


def test_rule_text_cannot_send_terminal_escapes(cli, mine, capsys):
    folder = mine("a.yml", {"s": {"Image|nonsense\x1b[2J": "x"}, "condition": "s"})
    cli(["test-rules", str(folder)])
    assert "\x1b" not in capsys.readouterr().out

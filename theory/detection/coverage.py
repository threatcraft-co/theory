"""
theory.detection.coverage
-------------------------
Which of an actor's techniques have a rule, and which have a rule that works?

A rule tagged T1003 is a claim. It becomes evidence when it fires on a
recording of someone doing T1003. The stages here keep the two apart:

    none      no rule claims this technique
    exists    a rule claims it, but nothing here has shown that it fires
    proven    a rule fired on a recorded attack using this technique

"proven" says the rule catches at least one real example. It does not say
the rule is quiet on normal activity, or that your logs reach it.
"""

from __future__ import annotations

import logging
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml
from sigma.exceptions import SigmaError, SigmaRegularExpressionError
from sigma.rule import SigmaRule

from theory.detection.evaluate import Unsupported, applies_to, fires
from theory.detection.recordings import Recording, load_recordings

logger = logging.getLogger(__name__)

# How a tested rule came out.
PROVEN = "proven"            # fired on a recorded attack it should catch
SILENT = "silent"            # recordings of its techniques exist, and it fired on none.
                             # Not proof it is broken: a technique can be done many ways
UNTESTED = "untested"        # no recording exists for its technique and log source
UNSUPPORTED = "unsupported"  # cannot be decided offline
INVALID = "invalid"          # not a usable Sigma rule

# How well a technique is covered.
STAGE_NONE, STAGE_EXISTS, STAGE_PROVEN = "none", "exists", "proven"

MAX_RULE_BYTES = 256 * 1024
MAX_RULE_VALUES = 50_000     # counted with YAML aliases expanded, see _check_size
# The C parser is safe_load's exact equivalent, about ten times faster.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_TECHNIQUE = re.compile(r"t\d{4}(?:\.\d{3})?", re.IGNORECASE)
_IGNORED_STATUS = {"deprecated", "unsupported"}

# SigmaHQ folders holding real rules. The others are placeholders, or
# compliance checks that do not describe an attack.
_LIBRARY_FOLDERS = ("rules", "rules-emerging-threats", "rules-threat-hunting", "rules-dfir")


@dataclass
class RuleResult:
    path: str
    title: str = ""
    rule_id: str = ""
    level: str = ""
    techniques: frozenset[str] = frozenset()
    outcome: str = UNTESTED
    detail: str = ""
    proven_for: frozenset[str] = frozenset()
    evidence: tuple[str, ...] = ()        # recordings it fired on
    rule: SigmaRule | None = field(default=None, repr=False, compare=False)


@dataclass
class TechniqueCoverage:
    technique_id: str
    name: str
    stage: str
    rules: list[RuleResult] = field(default_factory=list)
    suggestion: RuleResult | None = None  # a proven public rule that would close the gap


def load_rules(folder: Path) -> list[RuleResult]:
    """Every Sigma rule under `folder`. Broken files are reported, not hidden."""
    out: list[RuleResult] = []
    paths = [folder] if folder.is_file() else sorted(
        p for p in folder.rglob("*") if p.suffix in {".yml", ".yaml"} and p.is_file()
    )
    for path in paths:
        shown = path.name if folder.is_file() else str(path.relative_to(folder))
        try:
            if path.stat().st_size > MAX_RULE_BYTES:
                raise ValueError("file is too large to be a rule")
            document = yaml.load(path.read_text(encoding="utf-8"), Loader=_YAML_LOADER)  # noqa: S506
            _check_size(document)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            out.append(RuleResult(shown, outcome=INVALID, detail=_first_line(exc)))
            continue
        if not isinstance(document, dict) or "detection" not in document:
            continue                      # some other YAML file, such as a CI config
        if str(document.get("status", "")).lower() in _IGNORED_STATUS:
            continue
        result = RuleResult(
            shown,
            title=str(document.get("title") or shown),
            rule_id=str(document.get("id") or ""),
            level=str(document.get("level") or ""),
            techniques=_techniques(document.get("tags")),
        )
        try:
            result.rule = SigmaRule.from_dict(document)
        except SigmaRegularExpressionError as exc:
            # Usually look-around: fine in some SIEMs, but RE2 cannot run it.
            result.outcome, result.detail = UNSUPPORTED, _first_line(exc)
        except (SigmaError, ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
            result.outcome, result.detail = INVALID, _first_line(exc)
        out.append(result)
    return out


def load_library(repo: Path) -> tuple[list[RuleResult], list[Recording]]:
    """SigmaHQ's rules and the recordings that go with them."""
    rules: list[RuleResult] = []
    for name in _LIBRARY_FOLDERS:
        if (repo / name).is_dir():
            for result in load_rules(repo / name):
                result.path = f"{name}/{result.path}"
                rules.append(result)
    by_rule = {r.rule_id: r.techniques for r in rules if r.rule_id and r.techniques}
    return rules, load_recordings(repo, by_rule)


def test_rules(rules: Iterable[RuleResult], recordings: Iterable[Recording]) -> list[RuleResult]:
    """Run each rule against the recordings it ought to catch."""
    by_technique: dict[str, list[Recording]] = defaultdict(list)
    for recording in recordings:
        for technique in recording.techniques:
            by_technique[technique].append(recording)

    tested = list(rules)
    for result in tested:
        if result.rule is not None:
            _test(result, by_technique)
    return tested


test_rules.__test__ = False  # not a pytest test


def _test(result: RuleResult, by_technique: dict[str, list[Recording]]) -> None:
    if not result.techniques:
        result.outcome, result.detail = UNTESTED, "no ATT&CK technique tag"
        return

    relevant = 0
    proven: set[str] = set()
    evidence: list[str] = []
    seen: set[str] = set()
    for technique in sorted(result.techniques):
        for recording in by_technique.get(technique, ()):
            if recording.path in seen:
                continue
            seen.add(recording.path)
            try:
                events = [e for e in recording.events if applies_to(result.rule, e)]
                hit = [fires(result.rule, e) for e in events]
            except (Unsupported, SigmaError, RecursionError) as exc:
                result.outcome, result.detail = UNSUPPORTED, _first_line(exc)
                return
            if not events:
                continue
            relevant += 1
            if any(hit):
                proven |= recording.techniques & result.techniques
                evidence.append(recording.path)

    if proven:
        result.outcome, result.detail = PROVEN, f"fired on {len(evidence)} of {relevant} recordings"
        result.proven_for, result.evidence = frozenset(proven), tuple(evidence)
    elif relevant:
        result.outcome, result.detail = SILENT, f"fired on none of {relevant} recordings"
    else:
        result.outcome, result.detail = UNTESTED, "no recording for this technique and log source"


def cover(
    techniques: Iterable[dict[str, Any]],
    rules: Iterable[RuleResult],
    library: Iterable[RuleResult] = (),
) -> list[TechniqueCoverage]:
    """Stage each technique using `rules`, and suggest from `library`.

    `rules` is what the user runs. `library` is what they could adopt.
    """
    def index(items: Iterable[RuleResult]) -> dict[str, list[RuleResult]]:
        out: dict[str, list[RuleResult]] = defaultdict(list)
        for item in items:
            if item.outcome != INVALID:
                for technique in item.techniques:
                    out[technique].append(item)
        return out

    mine, public = index(rules), index(library)
    levels = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out: list[TechniqueCoverage] = []
    seen: set[str] = set()
    for technique in techniques:
        tid = str(technique.get("technique_id") or "").strip().upper()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        have = mine.get(tid, [])
        if any(tid in r.proven_for for r in have):
            stage = STAGE_PROVEN
        else:
            stage = STAGE_EXISTS if have else STAGE_NONE
        entry = TechniqueCoverage(
            tid, str(technique.get("technique_name") or technique.get("name") or ""), stage, have,
        )
        if stage != STAGE_PROVEN:
            options = [r for r in public.get(tid, []) if tid in r.proven_for]
            entry.suggestion = min(
                options,
                key=lambda r: (levels.get(r.level, 9), -len(r.evidence), r.title),
                default=None,
            )
        out.append(entry)
    return out


def summarise(items: list[TechniqueCoverage]) -> dict[str, int]:
    counts = Counter(i.stage for i in items)
    return {
        "techniques": len(items),
        "proven": counts[STAGE_PROVEN],
        "exists": counts[STAGE_EXISTS],
        "none": counts[STAGE_NONE],
        "closable": sum(1 for i in items if i.suggestion),
    }


def _check_size(document: Any) -> None:
    """Refuse a small file that YAML aliases expand into an enormous rule."""
    pending, count = [document], 0
    while pending:
        count += 1
        if count > MAX_RULE_VALUES:
            raise ValueError("rule expands to too many values")
        node = pending.pop()
        if isinstance(node, dict):
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)


def _techniques(tags: Any) -> frozenset[str]:
    found = set()
    for tag in tags if isinstance(tags, list) else []:
        namespace, _, name = str(tag).partition(".")
        if namespace.lower() == "attack" and _TECHNIQUE.fullmatch(name):
            found.add(name.upper())
    return frozenset(found)


def _first_line(exc: BaseException) -> str:
    return (str(exc).strip().splitlines() or [type(exc).__name__])[0][:200]

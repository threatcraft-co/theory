"""
theory.detection_cli
--------------------
    theory coverage --actor APT28 --rules ~/my-rules
    theory test-rules ~/my-rules
    theory save-rule --actor APT28 --technique T1003.003 --repo ~/my-rules

All run offline once `theory --update-bundles` and the SigmaHQ clone are in
place. Exit code: 0 on success, 1 when a rule fails under --strict, 2 when
the command could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="theory", description="Test detection rules on recorded attack logs.")
    commands = parser.add_subparsers(dest="command", required=True)

    coverage = commands.add_parser(
        "coverage", help="which of an actor's techniques your rules are shown to detect")
    coverage.add_argument("--actor", required=True)
    coverage.add_argument("--rules", type=Path, metavar="PATH",
                          help="your Sigma rules. Without it, SigmaHQ's public rules are measured instead")
    coverage.add_argument("--json", action="store_true", help="print JSON")

    testing = commands.add_parser("test-rules", help="run Sigma rules against recorded attack logs")
    testing.add_argument("rules", type=Path, metavar="PATH")
    testing.add_argument("--json", action="store_true", help="print JSON")
    testing.add_argument("--strict", action="store_true",
                         help="exit 1 if any rule is invalid or fires on nothing it could have caught")

    saving = commands.add_parser(
        "save-rule", help="commit a proven rule and its evidence to a new branch of a local Git repository")
    saving.add_argument("--actor", required=True)
    saving.add_argument("--technique", required=True, metavar="ID", help="for example T1003.003")
    saving.add_argument("--repo", required=True, type=Path, metavar="PATH", help="your local Git repository")
    saving.add_argument("--rule", dest="rules", type=Path, metavar="FILE",
                        help="your own rule. Without it, the best proven SigmaHQ rule is used")
    saving.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    try:
        import re2  # noqa: F401
        import sigma  # noqa: F401
    except ImportError:
        return _fail('This command needs extra packages. Install them with:\n  pip install -e ".[detect]"')

    if args.rules is not None and not args.rules.exists():
        return _fail(f"No such file or folder: {args.rules}")

    from collectors.sigma_rules import SIGMA_REPO_PATH, SigmaCollector
    if not SigmaCollector()._ensure_repo():
        return _fail("The SigmaHQ rule library is not available, so there is nothing to test against.")
    repo = Path(SIGMA_REPO_PATH)
    if not (repo / "regression_data").is_dir():
        return _fail("This SigmaHQ copy has no recorded attack logs. Run: theory --update-bundles")

    try:
        run = {"coverage": _coverage, "test-rules": _test_rules, "save-rule": _save_rule}[args.command]
        code = run(args, repo)
        sys.stdout.flush()
        return code
    except BrokenPipeError:               # output piped into something like `head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


def _coverage(args: argparse.Namespace, repo: Path) -> int:
    from theory._cli import _collect_and_map
    from theory.detection import coverage as cov

    profile = _collect_and_map(args.actor, "mitre")
    techniques = (profile or {}).get("techniques") or []
    if not techniques:
        return _fail(f"No ATT&CK techniques found for {args.actor!r}. Check the name with: theory --list-actors")

    library, recordings = cov.load_library(repo)
    cov.test_rules(library, recordings)
    if args.rules is None:
        items = cov.cover(techniques, library)
    else:
        items = cov.cover(techniques, cov.test_rules(cov.load_rules(args.rules), recordings), library)
    summary = cov.summarise(items)
    actor = str(profile.get("actor_name") or args.actor)

    if args.json:
        print(json.dumps({
            "actor": actor,
            "measured": "SigmaHQ public rules" if args.rules is None else str(args.rules),
            "summary": summary,
            "techniques": [{
                "technique_id": i.technique_id, "name": i.name, "stage": i.stage,
                "rules": [_rule_json(r) for r in i.rules],
                "suggestion": _rule_json(i.suggestion) if i.suggestion else None,
            } for i in items],
        }, indent=2))
        return 0

    total = summary["techniques"]
    whose = "SigmaHQ's public rules" if args.rules is None else "your rules"
    print(f"\n{_plain(actor)}: {total} techniques, measured against {whose}\n")
    for key, label in (
        ("proven", "Proven      a rule fired on a recorded attack"),
        ("exists", "Unproven    a rule exists, nothing shows it fires"),
        ("none",   "No rule"),
    ):
        print(f"  {summary[key]:>3}  {round(100 * summary[key] / total):>3}%  {label}")
    if args.rules is None:
        print("\nThese are public rules, not the ones you run. Add --rules PATH to measure your own.\n")
        return 0

    closable = [i for i in items if i.suggestion]
    if closable:
        print(f"\n{len(closable)} of the unproven and missing ones have a public rule that fired on a recorded attack:\n")
        for item in closable:
            print(f"  {item.technique_id:<10} {_plain(item.name)[:34]:<35} {_plain(item.suggestion.title)}")
            print(f"  {'':<10} {_plain(item.suggestion.path)}")
    print()
    return 0


def _test_rules(args: argparse.Namespace, repo: Path) -> int:
    from theory.detection import coverage as cov

    rules = cov.load_rules(args.rules)
    if not rules:
        return _fail(f"No Sigma rules found in {args.rules}")
    _library, recordings = cov.load_library(repo)
    cov.test_rules(rules, recordings)
    counts = Counter(r.outcome for r in rules)

    if args.json:
        print(json.dumps({"summary": dict(counts), "rules": [_rule_json(r) for r in rules]}, indent=2))
    else:
        print()
        order = (cov.INVALID, cov.SILENT, cov.UNSUPPORTED, cov.UNTESTED, cov.PROVEN)
        for rule in sorted(rules, key=lambda r: (order.index(r.outcome), r.path)):
            print(f"  {rule.outcome:<12} {_plain(rule.path)}\n  {'':<12} {_plain(rule.detail)}")
        print("\n" + ", ".join(f"{counts[o]} {o}" for o in reversed(order) if counts[o]) + "\n")
    return 1 if args.strict and (counts[cov.INVALID] or counts[cov.SILENT]) else 0


def _save_rule(args: argparse.Namespace, repo: Path) -> int:
    from theory._cli import _collect_and_map
    from theory.detection import coverage as cov
    from theory.detection.save import SaveError, save_rule

    wanted = args.technique.strip().upper()
    profile = _collect_and_map(args.actor, "mitre") or {}
    technique = next(
        (t for t in profile.get("techniques") or [] if str(t.get("technique_id")).upper() == wanted), None)
    if technique is None:
        return _fail(f"{wanted} is not a known technique of {args.actor!r}. List them with: "
                     f"theory coverage --actor {args.actor!r} --json")

    library, recordings = cov.load_library(repo)
    if args.rules is None:
        candidates = [r for r in library if wanted in r.techniques]
        [item] = cov.cover([technique], [], cov.test_rules(candidates, recordings))
        rule = item.suggestion
        if rule is None:
            return _fail(f"No public rule is proven for {wanted}. Test one of your own with --rule FILE")
        source = repo / rule.path
    else:
        if not args.rules.is_file():
            return _fail(f"--rule takes one rule file: {args.rules}")
        rules = cov.test_rules(cov.load_rules(args.rules), recordings)
        if not rules:
            return _fail(f"Not a Sigma rule: {args.rules}")
        rule, source = rules[0], args.rules

    try:
        saved = save_rule(
            args.repo, rule, source, technique, str(profile.get("actor_name") or args.actor),
            recordings, repo, public=args.rules is None,
        )
    except SaveError as exc:
        return _fail(str(exc))

    if args.json:
        print(json.dumps({
            "repository": str(saved.repository), "branch": saved.branch, "commit": saved.commit,
            "rule_path": saved.rule_path, "evidence_path": saved.evidence_path, "rule": _rule_json(rule),
        }, indent=2))
        return 0
    print(f"\nSaved to the new branch {saved.branch}\n")
    print(f"  Rule      {saved.rule_path}   {_plain(rule.title)}")
    print(f"  Evidence  {saved.evidence_path}   {_plain(rule.detail)}")
    print("\nYour files and current branch are unchanged, and nothing was pushed. Review it with:\n")
    print(f"  git -C {shlex.quote(str(saved.repository))} show {saved.branch}\n")
    return 0


def _rule_json(rule: Any) -> dict[str, Any]:
    return {
        "path": rule.path, "title": rule.title, "id": rule.rule_id, "level": rule.level,
        "techniques": sorted(rule.techniques), "outcome": rule.outcome, "detail": rule.detail,
        "proven_for": sorted(rule.proven_for), "evidence": list(rule.evidence),
    }


def _plain(text: str) -> str:
    """Rule files are third-party text: no control characters reach the terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def _fail(message: str) -> int:
    print(f"\n[theory] {message}\n", file=sys.stderr)
    return 2

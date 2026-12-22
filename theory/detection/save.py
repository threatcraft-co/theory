"""
theory.detection.save
---------------------
Save a proven rule, with the evidence for it, to a local Git repository.

The result is one commit on a new branch. It is built from Git objects
directly, so the user's checked-out files, index and current branch are not
touched, and nothing is pushed. Hooks and filters configured in the target
repository are not run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from sigma.rule import SigmaDetection

from theory.detection.coverage import PROVEN, RuleResult, load_rules
from theory.detection.evaluate import applies_to, fires
from theory.detection.recordings import Recording

SIGMAHQ_URL = "https://github.com/SigmaHQ/sigma"
SIGMAHQ_LICENCE = "Detection Rule License 1.1 (https://github.com/SigmaHQ/Detection-Rule-License)"

_GIT_TIMEOUT = 30
_MAX_FIELD = 500


class SaveError(Exception):
    """The rule was not saved. The message says why, for the user."""


@dataclass(frozen=True)
class Saved:
    repository: Path
    branch: str
    commit: str
    rule_path: str
    evidence_path: str


def save_rule(
    target: Path,
    result: RuleResult,
    source: Path,
    technique: dict[str, Any],
    actor: str,
    recordings: list[Recording],
    recordings_root: Path,
    *,
    public: bool,
) -> Saved:
    """Commit `source` and its evidence to a new branch of `target`.

    `public` says the rule is SigmaHQ's, which decides the credit it needs.
    """
    technique_id = str(technique["technique_id"])
    if result.outcome != PROVEN or technique_id not in result.proven_for:
        raise SaveError(f"{result.path} is not proven for {technique_id} ({result.detail}), so it was not saved.")

    root = _repository(target)
    existing = next((r for r in load_rules(root) if result.rule_id and r.rule_id == result.rule_id), None)
    if existing:
        raise SaveError(f"This rule is already in the repository: {_plain(existing.path)}")

    content = source.read_bytes()
    name = _slug(source.stem)
    rule_path, evidence_path = f"rules/{name}.yml", f"evidence/{name}.md"
    branch = f"theory/{technique_id.lower()}-{name}"
    evidence = _evidence(result, content, technique, actor, recordings, recordings_root, public)
    subject = f"Add detection for {technique_id}: {_plain(result.title)}"
    message = (
        f"{subject}\n\nUsed by {_plain(actor)}. The rule {result.detail}.\n"
        f"Evidence and limits: {evidence_path}\n"
    )

    base = _git(root, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False)
    if base:
        for path in (rule_path, evidence_path):
            if _git(root, "ls-tree", "--full-tree", base, "--", path):
                raise SaveError(f"{path} already exists in the repository.")
    if _git(root, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}", check=False):
        raise SaveError(f"The branch {branch} already exists. Merge or delete it first.")

    with tempfile.TemporaryDirectory(prefix="theory-") as scratch:
        index = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
        if base:
            _git(root, "read-tree", base, env=index)
        for path, data in ((rule_path, content), (evidence_path, evidence.encode())):
            blob = _git(root, "hash-object", "-w", "--no-filters", "--stdin", data=data)
            _git(root, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", env=index)
        tree = _git(root, "write-tree", env=index)
    parent = ("-p", base) if base else ()
    commit = _git(root, "commit-tree", tree, *parent, "-F", "-", data=message.encode())
    # The zero id makes this fail, rather than overwrite, if the branch appeared meanwhile.
    _git(root, "update-ref", f"refs/heads/{branch}", commit, "0" * len(commit))
    return Saved(root, branch, commit, rule_path, evidence_path)


def _evidence(
    result: RuleResult, content: bytes, technique: dict[str, Any], actor: str,
    recordings: list[Recording], recordings_root: Path, public: bool,
) -> str:
    technique_id = str(technique["technique_id"])
    names = ", ".join(_plain(s) for s in technique.get("sources") or []) or "not recorded"
    link = f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
    lines = [
        f"# Evidence: {_text(result.title)}", "",
        "## Why this rule", "",
        f"- Threat: {_text(actor)}",
        f"- Technique: [{technique_id}]({link}) {_text(technique.get('technique_name') or '')}",
        f"- Source of the link between them: {_text(names)}", "",
        "## The rule", "",
        f"- Rule id: {_text(result.rule_id or 'none')}",
        f"- Level: {_text(result.level or 'not set')}",
        f"- SHA-256: `{hashlib.sha256(content).hexdigest()}`",
    ]
    if public:
        author = getattr(result.rule, "author", None)
        lines += [
            f"- Origin: {SIGMAHQ_URL}, `{_code(result.path)}`, copied without changes",
            f"- Author: {_text(author or 'see the rule file')}",
            f"- Licence: {SIGMAHQ_LICENCE}. Keep the author's name with the rule.",
        ]
    lines += [
        "", "## The test", "",
        f"On {date.today().isoformat()} the rule {result.detail} of the techniques it is tagged with.",
        f"The recordings below come from SigmaHQ, which files each of them under {technique_id}.",
        "One recording can be filed under several techniques, so check that the event shows this one.", "",
    ]

    wanted = _fields(result.rule)
    hits = set(result.evidence)
    for recording in recordings:
        if recording.path not in hits or technique_id not in recording.techniques:
            continue
        digest = hashlib.sha256((recordings_root / recording.path).read_bytes()).hexdigest()
        event = next(e for e in recording.events if applies_to(result.rule, e) and fires(result.rule, e))
        shown = {
            k: str(event[k])[:_MAX_FIELD] for k in ("Channel", "EventID", *sorted(wanted)) if k in event
        }
        block = json.dumps(shown, indent=2)          # ASCII only, so no control characters
        fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", block)), default=0))
        lines += [
            f"### `{_code(recording.path)}`", "", f"SHA-256: `{digest}`", "",
            "Fields the rule looks at, in the event that matched:", "",
            f"{fence}json", block, fence, "",
        ]
    lines += [
        "## What this does not show", "",
        "- How often the rule fires on normal activity.",
        "- Whether your systems collect these logs, or name the fields the same way.",
        "- That it catches every way of carrying out the technique.", "",
        "To repeat the test: `theory test-rules rules/`", "",
    ]
    return "\n".join(lines)


def _fields(rule: Any) -> set[str]:
    found: set[str] = set()
    pending = list(rule.detection.detections.values())
    while pending:
        item = pending.pop()
        if isinstance(item, SigmaDetection):
            pending.extend(item.detection_items)
        elif item.field:
            found.add(item.field)
    return found


def _repository(target: Path) -> Path:
    if not target.is_dir():
        raise SaveError(f"No such folder: {target}")
    root = _git(target, "rev-parse", "--show-toplevel", check=False)
    if not root:
        raise SaveError(f"{target} is not a Git repository. Create one there with: git init")
    return Path(root)


def _git(
    where: Path, *args: str, data: bytes | None = None,
    env: dict[str, str] | None = None, check: bool = True,
) -> str:
    # Inherited GIT_* variables (for example inside a hook) could point the
    # command at another repository. The author's name and email may stay.
    clean = {
        k: v for k, v in os.environ.items()
        if not k.startswith("GIT_") or k.startswith(("GIT_AUTHOR_", "GIT_COMMITTER_", "GIT_CONFIG_"))
    }
    command = ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false", *args]
    try:
        done = subprocess.run(
            command, cwd=where, input=data if data is not None else b"", capture_output=True,
            timeout=_GIT_TIMEOUT, check=False, env={**clean, **(env or {})},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SaveError(f"Could not run git: {exc}") from exc
    if done.returncode:
        if not check:
            return ""
        reason = _plain(done.stderr.decode("utf-8", "replace").strip())
        raise SaveError(f"git {args[0]} failed: {reason}")
    return done.stdout.decode("utf-8", "replace").strip()


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:80] or "rule"


def _plain(text: Any) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())


def _text(value: Any) -> str:
    """Third-party text as literal Markdown: no links, HTML or formatting."""
    return re.sub(r"([\\`*_\[\]<>&|#!~])", r"\\\1", _plain(value))


def _code(value: Any) -> str:
    return _plain(value).replace("`", "'")

"""
theory.detection.recordings
---------------------------
Recorded attack logs that rules can be tested on.

SigmaHQ publishes a `regression_data/` tree beside its rules: for each of
several hundred rules, the real Windows event produced when someone ran the
technique. THEORY already clones that repository, so these are available
offline at no cost.

A recording's techniques are the ATT&CK tags of the rule it was made for.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

import yaml

logger = logging.getLogger(__name__)

# Recordings are single events; the largest real one is well under this.
MAX_RECORDING_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class Recording:
    rule_id: str                      # the SigmaHQ rule it was recorded for
    techniques: frozenset[str]        # e.g. {"T1059.001"}
    events: tuple[dict[str, Any], ...] = field(repr=False)
    path: str = ""                    # relative to the repository


def load_recordings(repo: Path, techniques_by_rule: dict[str, frozenset[str]]) -> list[Recording]:
    """Every readable recording in a SigmaHQ checkout.

    `techniques_by_rule` maps a SigmaHQ rule id to its ATT&CK techniques.
    Recordings whose rule is unknown are dropped: without a technique there
    is nothing they could prove.
    """
    out: list[Recording] = []
    for info in sorted((repo / "regression_data").glob("rules*/**/info.yml")):
        try:
            meta = yaml.safe_load(info.read_text(encoding="utf-8")) or {}
            rule_id = str(meta["rule_metadata"][0]["id"])
            sample = info.with_name(f"{rule_id}.json")
            if rule_id not in techniques_by_rule or not sample.is_file():
                continue
            if sample.stat().st_size > MAX_RECORDING_BYTES:
                raise ValueError("file too large")
            events = tuple(flatten(e) for e in _json_documents(sample.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError, KeyError, IndexError, TypeError, yaml.YAMLError) as exc:
            logger.warning("Skipping unreadable recording %s: %s", info.parent.name, exc)
            continue
        if events:
            out.append(Recording(
                rule_id, techniques_by_rule[rule_id], events, str(sample.relative_to(repo)),
            ))
    return out


def _json_documents(text: str) -> Iterator[dict[str, Any]]:
    """One or more JSON objects: a list, one per line, or simply run together."""
    decoder = json.JSONDecoder()
    position, end = 0, len(text)
    while True:
        while position < end and text[position].isspace():
            position += 1
        if position >= end:
            return
        value, position = decoder.raw_decode(text, position)
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict):
                yield item


def flatten(document: dict[str, Any]) -> dict[str, Any]:
    """A Windows event as the flat field names Sigma rules use.

    {"Event": {"System": {"EventID": 1}, "EventData": {"Image": "x"}}}
    becomes {"EventID": 1, "Image": "x", ...}. Documents that are not
    Windows events are returned as they are.
    """
    event = document.get("Event")
    if not isinstance(event, dict):
        return dict(document)

    fields: dict[str, Any] = {}
    system = event.get("System") or {}
    for key, value in system.items():
        if key == "Provider":
            name = _attributes(value).get("Name")
            if name:
                fields["Provider_Name"] = name
        elif not isinstance(value, (dict, list)):
            fields[key] = value
        elif isinstance(value, dict) and "#text" in value:
            fields[key] = value["#text"]

    data = event.get("EventData")
    if data is None:
        user_data = event.get("UserData") or {}
        nested = [v for k, v in user_data.items() if isinstance(v, dict) and k != "#attributes"]
        data = nested[0] if nested else {}
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "#attributes":
                continue
            if key == "Data":
                fields.update(_data_items(value))
            elif not isinstance(value, (dict, list)):
                fields[key] = value
    # Some providers name fields with spaces ("New Value"). Sigma rules use
    # the same names without them.
    for key in [k for k in fields if " " in k]:
        fields.setdefault(key.replace(" ", ""), fields[key])
    return fields


def _data_items(value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    unnamed: list[str] = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, dict):
            name = _attributes(item).get("Name")
            if name:
                out[name] = item.get("#text")
            elif isinstance(item.get("#text"), list):
                unnamed += [str(v) for v in item["#text"]]
            elif item.get("#text") is not None:
                unnamed.append(str(item["#text"]))
        elif item is not None:
            unnamed.append(str(item))
    if unnamed:
        out["Data"] = "\n".join(unnamed)
    return out


def _attributes(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    attributes = value.get("#attributes")
    return attributes if isinstance(attributes, dict) else {}

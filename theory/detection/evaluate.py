"""
theory.detection.evaluate
-------------------------
Does a Sigma rule fire on an event?

pySigma parses the rule and expands its modifiers; this walks the resulting
condition tree. Anything it cannot decide raises Unsupported, because a
wrong "yes" would report a detection the user does not have.

Rules and events are both third-party input. All pattern matching uses RE2,
which runs in linear time, so no rule can hang the process. RE2 has no
look-around or back-references; rules that need them are Unsupported.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Any

import re2
from sigma.conditions import (
    ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool, SigmaCasedString, SigmaCIDRExpression, SigmaCompareExpression, SigmaExists,
    SigmaExpansion, SigmaFieldReference, SigmaNull, SigmaNumber, SigmaRegularExpression,
    SigmaRegularExpressionFlag, SigmaString, SpecialChars,
)

__all__ = ["Unsupported", "applies_to", "fires"]

_SYSMON = "Microsoft-Windows-Sysmon/Operational"
_POWERSHELL = "Microsoft-Windows-PowerShell/Operational"

# Sigma log source -> the (channel, event ids) that carry it.
_CATEGORIES: dict[str, tuple[tuple[str, frozenset[int]], ...]] = {
    "process_creation":     ((_SYSMON, frozenset({1})),),
    "file_change":          ((_SYSMON, frozenset({2})),),
    "network_connection":   ((_SYSMON, frozenset({3})),),
    "process_termination":  ((_SYSMON, frozenset({5})),),
    "driver_load":          ((_SYSMON, frozenset({6})),),
    "image_load":           ((_SYSMON, frozenset({7})),),
    "create_remote_thread": ((_SYSMON, frozenset({8})),),
    "raw_access_thread":    ((_SYSMON, frozenset({9})),),
    "process_access":       ((_SYSMON, frozenset({10})),),
    "file_event":           ((_SYSMON, frozenset({11})),),
    "registry_event":       ((_SYSMON, frozenset({12, 13, 14})),),
    "registry_add":         ((_SYSMON, frozenset({12})),),
    "registry_delete":      ((_SYSMON, frozenset({12})),),
    "registry_set":         ((_SYSMON, frozenset({13})),),
    "registry_rename":      ((_SYSMON, frozenset({14})),),
    "create_stream_hash":   ((_SYSMON, frozenset({15})),),
    "sysmon_status":        ((_SYSMON, frozenset({4, 16})),),
    "pipe_created":         ((_SYSMON, frozenset({17, 18})),),
    "wmi_event":            ((_SYSMON, frozenset({19, 20, 21})),),
    "dns_query":            ((_SYSMON, frozenset({22})),),
    "file_delete":          ((_SYSMON, frozenset({23, 26})),),
    "clipboard_capture":    ((_SYSMON, frozenset({24})),),
    "process_tampering":    ((_SYSMON, frozenset({25})),),
    "file_block_executable": ((_SYSMON, frozenset({27})),),
    "file_executable_detected": ((_SYSMON, frozenset({29})),),
    "ps_module":            ((_POWERSHELL, frozenset({4103})),),
    "ps_script":            ((_POWERSHELL, frozenset({4104})),),
}

_SERVICES: dict[str, str] = {
    "sysmon": _SYSMON,
    "powershell": _POWERSHELL,
    "security": "Security",
    "system": "System",
    "application": "Application",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
}


class Unsupported(Exception):
    """This rule or log source cannot be decided here. Not a "no"."""


def applies_to(rule: SigmaRule, event: dict[str, Any]) -> bool:
    """Would this event reach this rule at all, given its log source?"""
    source = rule.logsource
    if source.product != "windows":
        raise Unsupported(f"log source {source.product or source.category or source.service}")
    channel = event.get("Channel")

    if source.category:
        wanted = _CATEGORIES.get(source.category)
        if wanted is None:
            raise Unsupported(f"log source category {source.category}")
        try:
            event_id = int(event.get("EventID", -1))
        except (TypeError, ValueError):
            return False
        return any(channel == c and event_id in ids for c, ids in wanted)
    if source.service:
        wanted_channel = _SERVICES.get(source.service)
        if wanted_channel is None:
            raise Unsupported(f"log source service {source.service}")
        return channel == wanted_channel
    return channel is not None            # "product: windows" alone means any Windows log


def fires(rule: SigmaRule, event: dict[str, Any]) -> bool:
    """True when any of the rule's conditions matches the event."""
    if "timeframe" in rule.detection.detections:
        raise Unsupported("timeframe")
    results = [_evaluate(c.parsed, event) for c in rule.detection.parsed_condition]
    return any(results)


def _evaluate(node: Any, event: dict[str, Any]) -> bool:
    # Every branch is evaluated, with no short-circuit, so an undecidable
    # part always surfaces instead of depending on argument order.
    if isinstance(node, ConditionAND):
        return all([_evaluate(a, event) for a in node.args])
    if isinstance(node, ConditionOR):
        return any([_evaluate(a, event) for a in node.args])
    if isinstance(node, ConditionNOT):
        return not _evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _matches(node.value, event.get(node.field), event)
    if isinstance(node, ConditionValueExpression):
        return _keyword(node.value, event)
    raise Unsupported(f"condition {type(node).__name__}")


def _matches(want: Any, have: Any, event: dict[str, Any]) -> bool:
    if isinstance(want, SigmaExpansion):
        return any([_matches(v, have, event) for v in want.values])
    if isinstance(want, SigmaExists):
        return (have is not None) == bool(want.exists)
    if isinstance(want, SigmaNull):
        return have is None or have == ""
    if isinstance(want, SigmaString):
        # An absent field and an empty one look the same in Windows logs,
        # but neither may satisfy a wildcard.
        if have is None:
            return False
        return _pattern(want).fullmatch(str(have)) is not None
    if isinstance(want, SigmaRegularExpression):
        return have is not None and _regex(want).search(str(have)) is not None
    if isinstance(want, SigmaNumber):
        return have is not None and str(have).strip() == str(want.number)
    if isinstance(want, SigmaBool):
        return have is not None and str(have).strip().lower() == str(want.boolean).lower()
    if isinstance(want, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(have)) in ipaddress.ip_network(want.cidr, strict=False)
        except ValueError:
            return False
    if isinstance(want, SigmaCompareExpression):
        try:
            left, right = float(have), float(want.number.number)
        except (TypeError, ValueError):
            return False
        return {
            "LT": left < right, "LTE": left <= right, "GT": left > right, "GTE": left >= right,
        }[want.op.name]
    if isinstance(want, SigmaFieldReference):
        other = event.get(want.field)
        if have is None or other is None:
            return False
        a, b = str(have), str(other)
        if not want.cased:
            a, b = a.lower(), b.lower()
        if want.starts_with and want.ends_with:
            return b in a
        if want.starts_with:
            return a.startswith(b)
        if want.ends_with:
            return a.endswith(b)
        return a == b
    raise Unsupported(f"value {type(want).__name__}")


def _keyword(want: Any, event: dict[str, Any]) -> bool:
    """A bare search term: found anywhere in the event."""
    if isinstance(want, SigmaExpansion):
        return any([_keyword(v, event) for v in want.values])
    values = [str(v) for v in event.values() if v is not None]
    if isinstance(want, SigmaRegularExpression):
        return any(_regex(want).search(v) for v in values)
    if isinstance(want, SigmaString):
        return any(_pattern(want).search(v) for v in values)
    if isinstance(want, SigmaNumber):
        return any(str(want.number) in v for v in values)
    raise Unsupported(f"keyword {type(want).__name__}")


def _pattern(value: SigmaString):
    parts = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re2.escape(part))
        else:
            raise Unsupported("placeholder")
    return _compile("".join(parts), "s" if isinstance(value, SigmaCasedString) else "is")


def _regex(value: SigmaRegularExpression):
    letters = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        SigmaRegularExpressionFlag.DOTALL: "s",
    }
    return _compile(value.regexp.to_plain(), "".join(sorted(letters[f] for f in value.flags)))


@lru_cache(maxsize=20_000)
def _compile(pattern: str, flags: str):
    try:
        return re2.compile(f"(?{flags}){pattern}" if flags else pattern)
    except re2.error as exc:
        raise Unsupported(f"regular expression ({exc})") from exc

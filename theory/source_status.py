"""
theory.source_status
--------------------
What each source did in one run, so that a dossier can say which sources
stayed silent instead of looking complete without them.

Sources report problems through logging and then return nothing. This listens
to the warnings a source logs while it runs and keeps the last one as the
reason.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from theory import keys
from theory.sources import BY_KEY, SOURCES

__all__ = ["FAILED", "NOTHING", "SKIPPED", "USED", "RunLog", "not_used", "problems"]

USED = "used"            # gave data for this dossier
NOTHING = "nothing"      # had nothing to add
FAILED = "failed"        # gave no data and logged a problem
SKIPPED = "skipped"      # could not run: no key, or not supported yet

_MAX_REASON = 200

# What a collector's record can hold, in the order it is reported.
_COUNTED = {
    "techniques": ("technique", "techniques"), "malware": ("malware or tool", "malware and tools"),
    "indicators": ("indicator", "indicators"), "campaigns": ("campaign", "campaigns"),
    "cves": ("CVE", "CVEs"), "advisories": ("advisory", "advisories"),
}
# The number each enricher leaves in the profile.
_ENRICHED = {
    "cisa_kev": ("kev_confirmed_count", "of the CVEs confirmed as exploited"),
    "nvd": ("nvd_enriched_count", "CVEs scored"),
    "sigma": ("sigma_rule_count", "rules"),
    "yara": ("yara_rule_count", "rules"),
    "threatfox": ("threatfox_ioc_count", "indicators"),
    "malware_bazaar": ("malware_bazaar_ioc_count", "indicators"),
    "urlhaus": ("urlhaus_ioc_count", "indicators"),
    "vendor": ("vendor_intel_count", "articles"),
    "greynoise": ("greynoise_enriched", "IP addresses checked"),
    "abuseipdb": ("abuseipdb_enriched", "IP addresses checked"),
    "shodan_internetdb": ("shodan_internetdb_enriched", "IP addresses checked"),
    "urlscan_io": ("urlscan_io_enriched", "domains and URLs checked"),
}


class _Listener(logging.Handler):
    """Keeps what one thread logs. Another dossier may be running beside it."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.thread = threading.get_ident()
        self.worst = 0
        self.reason = ""

    def emit(self, record: logging.LogRecord) -> None:
        if record.thread != self.thread or record.levelno < self.worst:
            return
        self.worst = record.levelno
        text = " ".join(record.getMessage().split())
        self.reason = text if len(text) <= _MAX_REASON else text[:_MAX_REASON].rstrip() + "…"


@dataclass
class RunLog:
    entries: list[dict[str, str]] = field(default_factory=list)

    def add(self, key: str, status: str, detail: str = "") -> None:
        self.entries.append({"source": key, "status": status, "detail": detail})

    def can_run(self, key: str) -> bool:
        """False, with the reason noted, if there is no point in starting it."""
        spec = BY_KEY.get(key)
        if spec is None:
            self.add(key, SKIPPED, "THEORY has no source with this name")
        elif spec.unavailable:
            self.add(key, SKIPPED, spec.unavailable)
        elif spec.key_required and not keys.get(spec.key_env or ""):
            self.add(key, SKIPPED, f"No key. Save it with: theory keys set {spec.key_env}")
        else:
            return True
        return False

    @contextmanager
    def collecting(self, key: str) -> Iterator[list[dict[str, Any]]]:
        """Run a collector. Append its record to the list this gives, if it has one."""
        records: list[dict[str, Any]] = []
        with self._listening() as heard:
            yield records
        counts = [
            f"{len(records[0][name])} {words[len(records[0][name]) > 1]}"
            for name, words in _COUNTED.items() if records and records[0].get(name)
        ]
        if records and (counts or records[0].get("description") or records[0].get("aliases")):
            self._add_used(key, ", ".join(counts) or "background on the actor", heard)
        else:
            self._add_silent(key, heard)

    @contextmanager
    def enriching(self, key: str, profile: dict[str, Any]) -> Iterator[None]:
        """Run an enricher that changes `profile` in place."""
        with self._listening() as heard:
            yield
        name, words = _ENRICHED[key]
        if profile.get(name):
            self._add_used(key, f"{profile[name]} {words}", heard)
        else:
            self._add_silent(key, heard)

    def _add_used(self, key: str, detail: str, heard: _Listener) -> None:
        self.add(key, USED, f"{detail}. Not complete: {heard.reason}" if heard.reason else detail)

    def _add_silent(self, key: str, heard: _Listener) -> None:
        if heard.reason:
            self.add(key, FAILED, heard.reason)
        else:
            self.add(key, NOTHING, "Nothing found for this dossier")

    @staticmethod
    @contextmanager
    def _listening() -> Iterator[_Listener]:
        listener = _Listener()
        root = logging.getLogger()
        root.addHandler(listener)
        try:
            yield listener
        finally:
            root.removeHandler(listener)


def problems(entries: list[dict[str, str]]) -> list[str]:
    """One line per source that was asked for and could not do its work."""
    return [f"{e['source']} {e['status']}: {e['detail']}" for e in entries if e["status"] in {FAILED, SKIPPED}]


def not_used(entries: list[dict[str, str]]) -> list[str]:
    """Sources this run was not asked to use."""
    asked = {e["source"] for e in entries}
    return [s.key for s in SOURCES if s.key not in asked]

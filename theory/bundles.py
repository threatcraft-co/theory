"""
theory.bundles
--------------
The data files THEORY downloads: where each comes from and where it goes.
Used by `theory --update-bundles` and `theory setup`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from theory import _net
from theory.paths import cache_path

__all__ = ["ATTACK", "KEV", "MISP_GALAXY", "Bundle", "attack_missing"]


@dataclass(frozen=True)
class Bundle:
    url: str
    cache_name: str
    validate: Callable[[Any], None]
    timeout: int = 120

    @property
    def path(self) -> Path:
        return cache_path(self.cache_name)

    def download(self) -> tuple[int, Any]:
        """(bytes written, parsed data). Raises DownloadError and keeps any old copy."""
        return _net.download_json(self.url, self.path, validate=self.validate, timeout=self.timeout)


ATTACK = Bundle(
    "https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack.json",
    "enterprise-attack.json", _net.validate_attack_bundle, timeout=300,
)
MISP_GALAXY = Bundle(
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
    "misp_galaxy/threat-actor.json", _net.validate_misp_galaxy,
)
KEV = Bundle(
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "cisa_kev/known_exploited_vulnerabilities.json", _net.validate_kev_catalog,
)

ATTACK_MISSING = (
    "The MITRE ATT&CK data has not been downloaded yet, so techniques are missing. "
    "To download it, run: theory --update-bundles"
)


def attack_missing() -> str:
    """What to tell the user when there is no ATT&CK data, or "" if there is."""
    return "" if ATTACK.path.is_file() else ATTACK_MISSING

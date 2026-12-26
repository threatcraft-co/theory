"""
collectors/mitre_attack.py
--------------------------
Fetches threat actor data from MITRE ATT&CK.

Resolution order (stops at first success):
  1. Local bundle  — .cache/enterprise-attack.json
  2. TAXII 2.1     — attack-taxii.mitre.org (live, may 429)

To pre-populate the local bundle:
  curl -L https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack.json \
       -o .cache/enterprise-attack.json
"""

from __future__ import annotations

import html
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from collectors.base import BaseCollector

from theory.paths import cache_path

logger = logging.getLogger(__name__)

try:
    from attackcti import attack_client  # type: ignore
    _ATTACKCTI_AVAILABLE = True
except ImportError:
    _ATTACKCTI_AVAILABLE = False
    # attackcti is an optional fallback for when there is no local bundle. Warning here, at
    # import time, fired on every run of every user with a local bundle (the normal
    # setup) and put a scary line at the top of every dossier. _get_client() already
    # logs an error if there is neither a bundle nor attackcti.
    logger.debug("attackcti not installed; using the local ATT&CK bundle only.")

SOURCE_ID   = "mitre_attack"
BUNDLE_PATH = cache_path("enterprise-attack.json")
MAX_RETRIES = 2
RETRY_DELAY = 3

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# "(Citation: Name)", where the name can hold brackets of its own.
_CITATION_RE = re.compile(r"\(Citation:[^()]*(?:\([^()]*\)[^()]*)*\)")

# ---------------------------------------------------------------------------
# Known first-seen dates and motivations per group (supplements STIX data)
# STIX intrusion-set objects don't reliably carry these fields.
# Sources: MITRE ATT&CK group pages, public threat reports.
# ---------------------------------------------------------------------------
_GROUP_METADATA: dict[str, dict] = {
    "G0007": {"first_seen": "2004", "motivations": ["espionage"],          "origin": "Russia"},
    "G0016": {"first_seen": "2008", "motivations": ["espionage"],          "origin": "Russia"},
    "G0032": {"first_seen": "2009", "motivations": ["espionage", "financial crime"], "origin": "North Korea"},
    "G0045": {"first_seen": "2009", "motivations": ["espionage"],          "origin": "China"},
    "G0096": {"first_seen": "2012", "motivations": ["espionage", "financial crime"], "origin": "China"},
    "G0034": {"first_seen": "2009", "motivations": ["espionage", "destructive"], "origin": "Russia"},
    "G0010": {"first_seen": "2004", "motivations": ["espionage"],          "origin": "Russia"},
    "G0064": {"first_seen": "2013", "motivations": ["espionage"],          "origin": "Iran"},
    "G0049": {"first_seen": "2014", "motivations": ["espionage"],          "origin": "Iran"},
    "G0094": {"first_seen": "2012", "motivations": ["espionage"],          "origin": "North Korea"},
    "G0046": {"first_seen": "2013", "motivations": ["financial crime"],    "origin": "Eastern Europe"},
    "G1017": {"first_seen": "2021", "motivations": ["espionage"],          "origin": "China"},
}


class MitreAttackCollector(BaseCollector):

    SOURCE_ID = SOURCE_ID

    def query(self, actor_name: str) -> dict | None:
        return self.collect(actor_name)

    def collect(self, actor_name: str) -> dict[str, Any] | None:
        client = self._get_client()
        if client is None:
            return None

        actor_obj = self._resolve_actor(client, actor_name)
        if actor_obj is None:
            logger.info("Actor %r not found in MITRE ATT&CK.", actor_name)
            return None

        logger.info("Resolved: %s (%s)", actor_obj.name, actor_obj.id)

        techniques = self._retry(self._get_techniques, client, actor_obj)
        malware    = self._retry(self._get_malware,    client, actor_obj)
        campaigns  = self._retry(self._get_campaigns,  client, actor_obj)

        return self._build_schema(actor_obj, techniques, malware, campaigns)

    # ------------------------------------------------------------------
    # Client init
    # ------------------------------------------------------------------

    def _get_client(self):
        if BUNDLE_PATH.exists():
            logger.info("Loading ATT&CK from local bundle: %s", BUNDLE_PATH)
            try:
                return _LocalBundleClient(BUNDLE_PATH)
            except Exception as exc:
                logger.warning("Local bundle load failed: %s — falling back to TAXII.", exc)

        if not _ATTACKCTI_AVAILABLE:
            from theory.bundles import ATTACK_MISSING
            logger.error(ATTACK_MISSING)
            return None

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                return attack_client()
            except Exception as exc:
                if "429" in str(exc) and attempt < MAX_RETRIES:
                    logger.warning("TAXII 429 — retrying in %ds…", RETRY_DELAY)
                    time.sleep(RETRY_DELAY)
                else:
                    logger.error("ATT&CK client init failed: %s", exc)
                    return None
        return None

    @staticmethod
    def _retry(fn, client, actor_obj, retries: int = MAX_RETRIES) -> list:
        for attempt in range(1, retries + 1):
            try:
                return fn(client, actor_obj)
            except Exception as exc:
                if "429" in str(exc) and attempt < retries:
                    logger.warning("%s 429 — retry %d/%d…", fn.__name__, attempt, retries)
                    time.sleep(RETRY_DELAY)
                else:
                    logger.warning("%s failed: %s", fn.__name__, exc)
                    return []
        return []

    # ------------------------------------------------------------------
    # Actor resolution
    # ------------------------------------------------------------------

    def _resolve_actor(self, client, name: str):
        """Find the ATT&CK group for an actor.

        Resolution order, strictest first:

          1. The pinned ATT&CK id from theory/data/actors.yaml. This is the
             normal path and the only one that is unambiguous by
             construction.
          2. An exact match on the group's own name or aliases, using the
             user's input and THEORY's canonical name only.

        What this deliberately no longer does is search the full MISP-derived
        alias set and take the first group that intersects it. MISP synonym
        lists merge groups ATT&CK keeps separate, so that approach returned
        APT38 for "Lazarus Group", APT17 for "APT41", and CURIUM for
        "APT35" — every TTP, malware family and detection-coverage number
        downstream inherited the wrong group with no warning.
        """
        from theory.actors import normalize_name, registry

        try:
            groups = client.get_groups()
        except Exception as exc:
            logger.error("get_groups() failed: %s", exc)
            return None

        # Revoked and deprecated groups are tombstones, not actors. The
        # current bundle carries 6 revoked and 9 deprecated intrusion-sets.
        live = [
            g for g in groups
            if not getattr(g, "revoked", False)
            and not (g.get("x_mitre_deprecated") if hasattr(g, "get") else False)
        ]

        identity = registry().get(name)

        # 1. Pinned id — exact, unambiguous
        if identity is not None and identity.mitre_id:
            for group in live:
                if _group_attack_id(group) == identity.mitre_id:
                    return group
            logger.warning(
                "%s is pinned to %s but that group is not in the local bundle "
                "— it may have been revoked upstream. Falling back to a name match.",
                identity.canonical, identity.mitre_id,
            )

        # 2. Exact name match on the user's input or THEORY's canonical name
        wanted = {normalize_name(name)}
        if identity is not None:
            wanted.add(normalize_name(identity.canonical))

        matches = []
        for group in live:
            names = {normalize_name(getattr(group, "name", "") or "")}
            names |= {normalize_name(a) for a in (getattr(group, "aliases", []) or []) if a}
            if wanted & names:
                matches.append(group)

        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            logger.warning(
                "%r matches %d ATT&CK groups (%s) — refusing to guess. "
                "Pin a mitre_id for this actor in actors.yaml.",
                name, len(matches),
                ", ".join(sorted(_group_attack_id(g) for g in matches)),
            )
        return None

    # ------------------------------------------------------------------
    # Data hydration
    # ------------------------------------------------------------------

    @staticmethod
    def _get_techniques(client, actor_obj) -> list[dict]:
        results: list[dict] = []
        raw = client.get_techniques_used_by_group(actor_obj)
        for entry in raw:
            t   = entry.get("object", entry) if isinstance(entry, dict) else entry
            tid = MitreAttackCollector._extract_tid(t)
            if not tid:
                continue

            # Pull detection from the technique object directly
            detection = ""
            for attr in ("x_mitre_detection", "detection"):
                val = None
                try:
                    val = getattr(t, attr, None)
                except Exception:
                    pass
                if not val and isinstance(t, _Obj):
                    val = t._d.get(attr)
                if val:
                    detection = str(val)
                    break

            # What ATT&CK says this actor did with it, unlike the description,
            # which is about the technique in general.
            relationship = entry.get("relationship") if isinstance(entry, dict) else None
            find_guidance = getattr(client, "get_detection_guidance", None)
            results.append({
                "technique_id":     tid,
                "technique_name":   getattr(t, "name", "") or "",
                "tactic":           (MitreAttackCollector._extract_tactics(t) or [""])[0],
                "tactics":          MitreAttackCollector._extract_tactics(t),
                "description":      _truncate(_plain_text(getattr(t, "description", "") or ""), 800),
                # Kept for CVE extraction (stripped after _build_schema)
                "_actor_use":       getattr(relationship, "description", "") or "",
                "detection":        _truncate(_plain_text(detection), 600),
                "detection_guidance": _truncate(_plain_text(find_guidance(t)), 600) if find_guidance else "",
                "sources":          [SOURCE_ID],
            })
        return results

    @staticmethod
    def _get_malware(client, actor_obj) -> list[dict]:
        results: list[dict] = []
        raw = client.get_software_used_by_group(actor_obj)
        for entry in raw:
            sw   = entry.get("object", entry) if isinstance(entry, dict) else entry
            name = getattr(sw, "name", "") or ""
            if not name:
                continue
            desc = getattr(sw, "description", "") or ""
            relationship = entry.get("relationship") if isinstance(entry, dict) else None
            results.append({
                "name":              name,
                # ATT&CK keeps public and built-in tools apart from malware.
                "type":              "tool" if getattr(sw, "type", "") == "tool" else "malware",
                "description":       _plain_text(desc),
                "_actor_use":        getattr(relationship, "description", "") or "",
            })
        return results

    @staticmethod
    def _get_campaigns(client, actor_obj) -> list[dict]:
        results: list[dict] = []
        try:
            raw = client.get_campaigns_used_by_group(actor_obj)
        except AttributeError:
            return results
        for entry in raw:
            c    = entry.get("object", entry) if isinstance(entry, dict) else entry
            name = getattr(c, "name", "") or ""
            if not name:
                continue
            desc = getattr(c, "description", "") or ""
            results.append({
                "name":              name,
                "description":       _plain_text(desc),
                "_full_description": desc,
                "url":               _campaign_url(c),
                "first_seen":        getattr(c, "first_seen", None),
                "last_seen":         getattr(c, "last_seen", None),
            })
        return results

    # ------------------------------------------------------------------
    # Schema builder
    # ------------------------------------------------------------------

    def _build_schema(self, actor_obj, techniques, malware, campaigns) -> dict:
        actor_name = getattr(actor_obj, "name", "") or ""
        aliases    = [a for a in (getattr(actor_obj, "aliases", []) or [])
                      if (a or "").lower() != actor_name.lower()]
        gid        = self._extract_mitre_group_id(actor_obj)

        # Pull enriched metadata from the supplement table if available
        meta       = _GROUP_METADATA.get(gid, {})

        # CVEs that ATT&CK says this actor used.
        cves = self._extract_cves(
            actor_desc=getattr(actor_obj, "description", "") or "",
            techniques=techniques,
            malware=malware,
            campaigns=campaigns,
        )

        # Strip internal full-text fields used only for CVE extraction.
        # These would bloat the output profile and confuse reporters.
        for t in techniques:
            t.pop("_actor_use", None)
        for m in malware:
            m.pop("_actor_use", None)
        for c in campaigns:
            c.pop("_full_description", None)

        return {
            "actor_name":  actor_name,
            "source_id":   SOURCE_ID,
            "aliases":     aliases,
            "description": _truncate(_plain_text(
                               getattr(actor_obj, "description", "") or ""), 1200),
            "origin":      meta.get("origin") or self._infer_origin(actor_obj),
            "first_seen":  meta.get("first_seen") or self._extract_first_seen(actor_obj),
            "motivations": meta.get("motivations") or self._extract_motivations(actor_obj),
            "techniques":  techniques,
            "indicators":  [],
            "malware":     malware,
            "campaigns":   campaigns,
            "sectors":     [],
            "cves":        cves,
            "raw_source":  "MITRE ATT&CK Enterprise",
            "mitre_id":    gid,
        }

    @staticmethod
    def _extract_cves(
        actor_desc: str,
        techniques: list[dict],
        malware: list[dict],
        campaigns: list[dict],
    ) -> list[dict]:
        """CVEs in text that ATT&CK wrote about this actor.

        Descriptions of techniques and software are about anyone who uses
        them. Reading CVEs from those blamed APT28 for Shellshock and a MySQL
        bug, which ATT&CK only cites as examples of T1190, and missed the ones
        it says APT28 exploited. Citations are left out for the same reason.

        Each entry tracks where the CVE was mentioned (technique, malware,
        campaign or actor) so reporters can show provenance.
        """
        found: dict[str, dict] = {}   # cve_id -> entry (dedupe by upper CVE)

        def _scan(text: str, context: str, ref: str = "") -> None:
            if not text:
                return
            for match in _CVE_RE.findall(_CITATION_RE.sub("", text)):
                cve_upper = match.upper()
                if cve_upper in found:
                    # Append additional context to existing entry
                    ctx_list = found[cve_upper].setdefault("mitre_contexts", [])
                    if context and context not in ctx_list:
                        ctx_list.append(context)
                    if ref and ref not in found[cve_upper].get("mitre_references", []):
                        found[cve_upper].setdefault("mitre_references", []).append(ref)
                else:
                    found[cve_upper] = {
                        "cve_id": cve_upper,
                        "sources": [SOURCE_ID],
                        "mitre_contexts": [context] if context else [],
                        "mitre_references": [ref] if ref else [],
                    }

        _scan(actor_desc, "actor_description")

        for t in techniques or []:
            _scan(t.get("_actor_use", ""), "technique", t.get("technique_id", ""))

        for m in malware or []:
            _scan(m.get("_actor_use", ""), "malware", m.get("name", ""))

        for c in campaigns or []:
            desc_text = c.get("_full_description") or c.get("description", "")
            _scan(desc_text, "campaign", c.get("name", ""))

        return list(found.values())

    # ------------------------------------------------------------------
    # Attribute utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_tid(t) -> str:
        for ref in (getattr(t, "external_references", []) or []):
            ext_id = getattr(ref, "external_id", "") or (
                ref.get("external_id", "") if isinstance(ref, dict) else "")
            if re.match(r"^T\d{4}(\.\d{3})?$", ext_id):
                return ext_id
        return ""

    @staticmethod
    def _extract_tactics(t) -> list[str]:
        tactics = []
        for phase in (getattr(t, "kill_chain_phases", []) or []):
            name = (getattr(phase, "phase_name", "")
                    or (phase.get("phase_name", "") if isinstance(phase, dict) else ""))
            if name:
                tactics.append(name.replace("-", " ").title())
        return tactics

    @staticmethod
    def _extract_first_seen(actor_obj) -> str:
        # Scan description for earliest 4-digit year
        desc  = getattr(actor_obj, "description", "") or ""
        years = re.findall(r"\b(19|20)\d{2}\b", desc)
        return min(years) if years else ""

    @staticmethod
    def _extract_motivations(actor_obj) -> list[str]:
        m = []
        primary = getattr(actor_obj, "primary_motivation", "") or ""
        if primary:
            m.append(primary)
        m.extend(getattr(actor_obj, "secondary_motivations", []) or [])
        return list(dict.fromkeys(m))

    @staticmethod
    def _infer_origin(actor_obj) -> str:
        hints = {
            "russia": "Russia", "soviet": "Russia",
            "china":  "China",  "prc": "China",
            "iran":   "Iran",
            "dprk":   "North Korea", "north korea": "North Korea",
        }
        for contrib in (getattr(actor_obj, "x_mitre_contributors", []) or []):
            for hint, country in hints.items():
                if hint in (contrib or "").lower():
                    return country
        desc = (getattr(actor_obj, "description", "") or "").lower()
        for hint, country in hints.items():
            if hint in desc:
                return country
        return ""

    @staticmethod
    def _extract_mitre_group_id(actor_obj) -> str:
        for ref in (getattr(actor_obj, "external_references", []) or []):
            ext_id = getattr(ref, "external_id", "") or (
                ref.get("external_id", "") if isinstance(ref, dict) else "")
            if re.match(r"^G\d{4}$", ext_id):
                return ext_id
        return ""


# ---------------------------------------------------------------------------
# Local bundle client
# ---------------------------------------------------------------------------

class _LocalBundleClient:
    """
    Reads enterprise-attack.json from disk.
    Duck-typed to match attackcti's interface.
    """

    def __init__(self, path: Path):
        raw  = json.loads(path.read_text(encoding="utf-8"))
        objs = raw.get("objects", [])
        self._by_id:   dict[str, _Obj]        = {o["id"]: _Obj(o) for o in objs}
        self._by_type: dict[str, list[_Obj]]  = {}
        for o in self._by_id.values():
            self._by_type.setdefault(o.type, []).append(o)
        # Relationship index: source_ref → list[_Obj]
        self._rels: dict[str, list[_Obj]] = {}
        for r in self._by_type.get("relationship", []):
            self._rels.setdefault(r.source_ref, []).append(r)
        # technique id -> its detection strategies
        self._detected_by: dict[str, list[_Obj]] = {}
        for r in self._by_type.get("relationship", []):
            strategy = self._by_id.get(r.source_ref)
            if r.relationship_type == "detects" and strategy and strategy.type == "x-mitre-detection-strategy":
                self._detected_by.setdefault(r.target_ref, []).append(strategy)

    def get_detection_guidance(self, technique) -> str:
        """How ATT&CK says to detect a technique.

        ATT&CK 18 moved this out of the technique, into detection strategies
        with one analytic per platform.
        """
        parts = []
        for strategy in self._detected_by.get(technique.id, []):
            if strategy.get("revoked") or strategy.get("x_mitre_deprecated"):
                continue
            parts.append(f"{strategy.name}.")
            for ref in strategy.get("x_mitre_analytic_refs") or []:
                analytic = self._by_id.get(ref)
                if analytic and analytic.get("description"):
                    platforms = ", ".join(analytic.get("x_mitre_platforms") or [])
                    text = analytic.description
                    parts.append(f"{platforms}: {text}" if platforms and platforms != "PRE" else text)
        return " ".join(parts)

    def get_groups(self) -> list:
        return self._by_type.get("intrusion-set", [])

    def get_techniques_used_by_group(self, group) -> list[dict]:
        return self._related(group, "uses", {"attack-pattern"})

    def get_software_used_by_group(self, group) -> list[dict]:
        return self._related(group, "uses", {"tool", "malware"})

    def get_campaigns_used_by_group(self, group) -> list[dict]:
        return self._related(group, "attributed-to", {"campaign"}, reverse=True)

    def _related(self, source_obj, rel_type: str,
                 target_types: set[str], reverse: bool = False) -> list[dict]:
        results = []
        if reverse:
            for rel in self._by_type.get("relationship", []):
                if rel.relationship_type != rel_type:
                    continue
                if rel.target_ref != source_obj.id:
                    continue
                obj = self._by_id.get(rel.source_ref)
                if obj and obj.type in target_types and not getattr(obj, "revoked", False):
                    results.append({"object": obj, "relationship": rel})
        else:
            for rel in self._rels.get(source_obj.id, []):
                if rel.relationship_type != rel_type:
                    continue
                obj = self._by_id.get(rel.target_ref)
                if obj and obj.type in target_types and not getattr(obj, "revoked", False):
                    results.append({"object": obj, "relationship": rel})
        return results


class _Obj:
    """Attribute-access wrapper around a raw STIX dict."""

    __slots__ = ("_d",)

    def __init__(self, d: dict):
        object.__setattr__(self, "_d", d)

    def __getattr__(self, name: str):
        try:
            return object.__getattribute__(self, "_d")[name]
        except KeyError:
            raise AttributeError(name)

    def get(self, key, default=None):
        return object.__getattribute__(self, "_d").get(key, default)

    def __repr__(self):
        d = object.__getattribute__(self, "_d")
        return f"<_Obj type={d.get('type')} name={d.get('name')}>"


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _campaign_url(campaign_obj) -> str:
    """Extract the ATT&CK URL for a campaign object."""
    refs = getattr(campaign_obj, "external_references", []) or []
    for ref in refs:
        if getattr(ref, "source_name", "") == "mitre-attack":
            return getattr(ref, "url", "")
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            return ref.get("url", "")
    return ""


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _plain_text(text: str) -> str:
    """ATT&CK's text without its links, citations and HTML tags."""
    text = _strip_markdown_links(_CITATION_RE.sub("", html.unescape(text)))
    text = re.sub(r"</?(?:code|br|b|i|em|strong|p|ul|li)\s*/?>", "", text, flags=re.IGNORECASE)
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r" +([.,;])", r"\1", text).strip()


def _strip_markdown_links(text: str) -> str:
    """Convert [label](url) → label and bare (url) fragments → ''."""
    # [label](url) → label
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    # Leftover bare (url) at start of description (malformed STIX)
    text = re.sub(r"^\s*\(https?://[^)]+\)\s*", "", text)
    return text.strip()


def _group_attack_id(group) -> str:
    """ATT&CK group id (G0007) from a STIX intrusion-set's external refs."""
    refs = getattr(group, "external_references", None) or []
    for ref in refs:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            return ref.get("external_id", "") or ""
    return ""

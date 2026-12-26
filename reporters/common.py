"""What the terminal, Markdown and HTML dossiers say the same way."""

from __future__ import annotations

from collections import Counter
from typing import Any

from theory.source_status import FAILED, NOTHING, SKIPPED, USED, not_used

CVE_TITLE = "Vulnerabilities Linked to This Actor"
CVE_COLUMNS = ("CVE ID", "Product", "Vendor", "In CISA KEV since", "Linked by")

STATUS_LABELS = {USED: "Used", NOTHING: "No data", FAILED: "Failed", SKIPPED: "Skipped"}

NO_GUIDANCE = "—"


def cve_row(cve: dict[str, Any]) -> tuple[str, ...]:
    """Values for CVE_COLUMNS. CISA advisories and the KEV catalog name the fields differently."""
    added = cve.get("kev_date_added") or cve.get("date_added") or ""
    if not added:
        added = "Not listed" if cve.get("kev_confirmed") is False else "Not checked"
    linked = [s for s in cve.get("sources") or [] if s not in {"cisa_kev", "nvd"}]    # these name no actor
    where = ", ".join(cve.get("mitre_references") or [])
    return (
        cve.get("cve_id", ""),
        cve.get("kev_product") or cve.get("product") or "",
        cve.get("kev_vendor") or cve.get("vendor") or "",
        added,
        ", ".join(linked) + (f" ({where})" if where else ""),
    )


def period(campaign: dict[str, Any]) -> str:
    """"2022-02 – 2024-11". ATT&CK gives months, written as the first moment of one."""
    first, last = (str(campaign.get(name) or "")[:7] for name in ("first_seen", "last_seen"))
    return f"{first or '?'} – {last or '?'}" if first or last else ""


def guidance(technique: dict[str, Any]) -> str:
    """A matching public rule if there is one, or ATT&CK's own advice."""
    return technique.get("detection") or technique.get("detection_guidance") or ""


def indicator_counts(indicators: list[dict[str, Any]]) -> str:
    """"alienvault_otx: 40, threatfox: 3". One seen by two sources counts for both."""
    counts = Counter(source for i in indicators for source in i.get("sources") or [i.get("source") or "unknown"])
    return ", ".join(f"{name}: {count}" for name, count in counts.most_common())


def source_rows(profile: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(source, status, detail) for every source this run was asked to use."""
    return [(e["source"], STATUS_LABELS[e["status"]], e["detail"]) for e in profile.get("source_status") or []]


def unused_note(profile: dict[str, Any]) -> str:
    if not profile.get("source_status"):
        return ""
    names = not_used(profile["source_status"])
    return f"Not selected for this dossier: {', '.join(names)}" if names else ""

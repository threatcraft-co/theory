"""
reporters/dossier.py
--------------------
Renders a merged CommonSchema profile as:
  1. Rich terminal output (falls back to plain text if Rich not installed)
  2. Markdown file → output/dossiers/<actor>.md

Sections rendered:
  - Overview (origin, first seen, motivations, aliases)
  - TTP Table (Technique ID | Tactic | Name | Confidence)
  - Detection Opportunities
  - Associated Malware / Tools
  - Campaigns
  - Targeted Sectors           [CISA Phase 3]
  - Vulnerabilities            [CISA Phase 3]
  - CISA Advisories            [CISA Phase 3]
"""

from __future__ import annotations

import logging
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reporters.common import (
    CVE_COLUMNS, CVE_TITLE, NO_GUIDANCE, cve_row, guidance, indicator_counts, period, source_rows, unused_note,
)
from reporters.evidence import evidence_markdown, markdown, removed_note

logger = logging.getLogger(__name__)


def _confidence_word(confidence: Any) -> str:
    """HIGH, MED, LOW or nothing. abuse.ch gives 0-100, and the deduplicator gives a word."""
    if isinstance(confidence, str):
        return {"HIGH": "HIGH", "MEDIUM": "MED", "LOW": "LOW"}.get(confidence.strip().upper(), "")
    if not confidence:
        return ""
    return "HIGH" if confidence >= 100 else "MED" if confidence >= 75 else "LOW"

# Resolved at call time via theory.paths so THEORY_HOME and
# installed-package use work from any working directory.
def _output_dir() -> Path:
    from theory.paths import dossier_dir
    return dossier_dir()

try:
    from rich.console import Console
    from rich.table   import Table
    from rich.panel   import Panel
    from rich.text    import Text
    from rich.markup  import escape
    from rich         import box as rich_box
    _RICH = True
except ImportError:
    _RICH = False



# ---------------------------------------------------------------------------
# IOC defanging — industry standard for safe sharing of malicious indicators
# ---------------------------------------------------------------------------

_DEFANG_TYPES = {"url", "domain", "ip"}

def _defang(ioc_type: str, value: str) -> str:
    """
    Defang a potentially dangerous IOC value for safe display in reports.

    Applies industry-standard defanging so that URLs, domains, and IPs
    cannot be accidentally clicked or resolved:
      - http:// → hxxp://
      - https:// → hxxps://
      - Dots in domain/IP positions → [.]
      - Colon in ip:port → [:]

    Hashes and other types are returned unchanged.
    """
    if ioc_type not in _DEFANG_TYPES:
        return value
    if not value:
        return value

    # Defang scheme
    v = value.replace("https://", "hxxps://").replace("http://", "hxxp://")

    # Defang dots in domain/IP — but not in path after the domain
    # Strategy: split on scheme separator, defang the host portion only
    if "hxxp" in v or "://" in v:
        # Has a scheme — split into scheme + rest
        sep = v.find("://")
        scheme = v[:sep + 3]           # "hxxps://"
        rest   = v[sep + 3:]           # "142.0.68.2/path/to/file.php"
        # Defang dots only in the host (before first /)
        slash  = rest.find("/")
        if slash == -1:
            host = rest
            path = ""
        else:
            host = rest[:slash]
            path = rest[slash:]
        host = host.replace(".", "[.]")
        v = scheme + host + path
    else:
        # No scheme — plain domain or IP, defang all dots
        v = v.replace(".", "[.]")

    return v


# ---------------------------------------------------------------------------
# Detection repository suggestions — surfaces relevant detection resources
# based on actor targeted sectors, platforms, and techniques
# ---------------------------------------------------------------------------

_DETECTION_REPOS_CACHE: list[dict] | None = None

def _load_detection_repos() -> list[dict]:
    """Load detection repos from config/detection_repos.yaml."""
    global _DETECTION_REPOS_CACHE
    if _DETECTION_REPOS_CACHE is not None:
        return _DETECTION_REPOS_CACHE
    try:
        import yaml
        from theory.paths import config_file
        config_path = config_file("detection_repos.yaml")
        if not config_path.exists():
            return []
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        _DETECTION_REPOS_CACHE = data.get("detection_repos", [])
        return _DETECTION_REPOS_CACHE
    except Exception:
        return []


def _match_detection_repos(profile: dict, max_results: int = 6) -> list[dict]:
    """
    Match detection repos to this actor profile based on:
    - Actor targeted sectors → sector tags
    - Actor techniques (tactics) → platform tags
    - Actor malware types → platform tags

    Returns a ranked list of the most relevant repos.
    """
    repos = _load_detection_repos()
    if not repos:
        return []

    # Build a tag set from the profile
    profile_tags: set[str] = set()

    # From sectors
    for s in (profile.get("sectors") or []):
        profile_tags.add(s.lower().replace(" ", "-"))

    # From technique tactics
    for t in (profile.get("techniques") or []):
        tac = (t.get("tactic") or "").lower().replace(" ", "-")
        if tac:
            profile_tags.add(tac)

    # From malware types
    for m in (profile.get("malware") or []):
        mtype = (m.get("type") or "").lower()
        if mtype:
            profile_tags.add(mtype)

    # Always include universal tags
    profile_tags.add("universal")

    # Score each repo by tag overlap
    scored: list[tuple[int, dict]] = []
    for repo in repos:
        repo_tags = set(repo.get("tags", []))
        overlap   = len(profile_tags & repo_tags)
        # Tier 1 repos get a bonus
        tier_bonus = 2 if repo.get("tier") == 1 else 0
        score = overlap + tier_bonus
        if score > 0:
            scored.append((score, repo))

    scored.sort(key=lambda x: -x[0])
    return [r for _, r in scored[:max_results]]

class DossierReporter:

    def render(self, profile: dict[str, Any]) -> None:
        if _RICH:
            self._render_rich(profile)
        else:
            self._render_plain(profile)

    def save_markdown(self, profile: dict[str, Any]) -> Path:
        _output_dir()
        actor_slug = _canonical_slug(profile)
        path = _output_dir() / f"{actor_slug}.md"
        path.write_text(self._build_markdown(profile), encoding="utf-8")
        logger.info("Dossier saved → %s", path)
        return path

    # ------------------------------------------------------------------
    # Rich renderer
    # ------------------------------------------------------------------

    def _render_rich(self, profile: dict[str, Any]) -> None:
        console  = Console()
        actor    = profile.get("actor_name", "Unknown")
        gid      = profile.get("mitre_group_id", "")
        origin   = profile.get("origin", "Unknown")
        first    = profile.get("first_seen", "Unknown")
        motives  = ", ".join(profile.get("motivations", [])) or "Unknown"
        aliases  = ", ".join(profile.get("aliases", [])) or "—"
        desc     = profile.get("description", "")
        sources  = ", ".join(profile.get("sources_cited", [])) or "unknown"

        header = f"[bold cyan]{actor}[/]"
        if gid:
            header += f"  [dim]({gid})[/]"

        console.print()
        console.print(Panel(header, expand=False))
        console.print()

        meta = Table.grid(padding=(0, 2))
        meta.add_column(style="dim")
        meta.add_column()
        meta.add_row("Sources",       sources)
        meta.add_row("Origin",        origin)
        meta.add_row("First Seen",    first)
        meta.add_row("Motivations",   motives)
        meta.add_row("Also Known As", aliases)
        console.print(meta)

        if rows := source_rows(profile):
            colours = {"Used": "green", "Failed": "red", "Skipped": "yellow"}
            console.print()
            console.print("[bold]Source Results[/]")
            results = Table("Source", "Result", "Detail", box=rich_box.SIMPLE_HEAD, header_style="bold magenta")
            for name, status, detail in rows:
                results.add_row(name, Text(status, style=colours.get(status, "dim")), Text(detail))
            console.print(results)
            if note := unused_note(profile):
                console.print(Text(f"  {note}", style="dim"))

        # Actor overview — LLM synopsis takes priority over raw MITRE description
        overview = profile.get("actor_overview", "")
        if overview:
            console.print()
            console.print(Panel(
                Text(textwrap.fill(overview, 90)),
                title="[bold cyan]Intelligence Overview[/]",
                border_style="cyan",
                subtitle="[dim]Written by AI, each statement matched to a source quote[/]",
            ))
        elif desc:
            console.print()
            console.print(Panel(textwrap.fill(desc, 90), title="[bold]Overview[/]", border_style="dim"))

        # TTP table
        techniques = profile.get("techniques", [])
        if techniques:
            console.print()
            console.print("[bold]TTP Table[/]")
            ttp = Table("Technique ID", "Tactic", "Name", "Confidence", "Detection Guidance",
                        box=rich_box.SIMPLE_HEAD, header_style="bold magenta")
            detections: list[dict] = []
            for t in sorted(techniques, key=lambda x: x.get("technique_id", "")):
                conf     = t.get("confidence", "low").upper()
                conf_fmt = {"HIGH": "[green]HIGH[/]", "MEDIUM": "[yellow]MED[/]", "LOW": "[red]LOW[/]"}.get(conf, conf)
                det      = guidance(t)
                ttp.add_row(
                    t.get("technique_id", ""),
                    t.get("tactic", ""),
                    t.get("technique_name", ""),
                    conf_fmt,
                    Text(textwrap.shorten(det, 60, placeholder="…") if det else NO_GUIDANCE),
                )
                if t.get("detection"):
                    detections.append(t)
            console.print(ttp)

            if detections:
                console.print()
                console.print("[bold]Detection Opportunities[/]")
                console.print(
                    "[dim]Full Sigma rules are in the saved markdown dossier. "
                    "Showing summary view here.[/dim]"
                )
                console.print()
                for d in detections:
                    sigma_rules = d.get("sigma_rules", [])
                    if sigma_rules:
                        # Show one condensed summary line per technique
                        top_rule  = sigma_rules[0]
                        count     = len(sigma_rules)
                        top_level = top_rule.get("level", "").upper()
                        level_fmt = {
                            "HIGH":     "[red]HIGH[/]",
                            "MEDIUM":   "[yellow]MED[/]",
                            "LOW":      "[dim]LOW[/]",
                            "CRITICAL": "[bold red]CRIT[/]",
                        }.get(top_level, f"[dim]{top_level}[/]")
                        logsrc = top_rule.get("logsource", "")
                        more   = f" [dim]+{count - 1} more[/dim]" if count > 1 else ""
                        console.print(
                            f"  [cyan]{d['technique_id']}[/] "
                            f"[dim]{d.get('technique_name','')}[/]  "
                            f"[dim]▸[/] {top_rule['title']} "
                            f"{level_fmt}"
                            f"  [dim]{logsrc}[/dim]"
                            f"{more}"
                        )
                    else:
                        det = d.get("detection", "")
                        if det:
                            console.print(
                                f"  [cyan]{d['technique_id']}[/] "
                                f"[dim]{textwrap.shorten(det, 80, placeholder='…')}[/]"
                            )
                console.print()

        # Malware
        malware = profile.get("malware", [])
        if malware:
            console.print("[bold]Associated Malware / Tools[/]")
            mw = Table("Name", "Type", box=rich_box.SIMPLE_HEAD,
                       header_style="bold magenta", show_lines=False)
            for m in malware:
                mw.add_row(Text(m.get("name", "")), m.get("type", ""))
            console.print(mw)

            # Full descriptions below the table
            for m in malware:
                desc = (m.get("description") or "").strip()
                if not desc:
                    continue
                name = m.get("name", "")
                console.print(Text(f"  {name}", style="bold cyan"))
                wrapped = textwrap.fill(desc, width=88,
                                        initial_indent="    ",
                                        subsequent_indent="    ")
                console.print(Text(wrapped, style="dim"))
                console.print()

        # IOCs
        indicators = profile.get("indicators", [])
        if indicators:
            console.print()
            ioc_title = f"[bold]Indicators of Compromise[/] [dim]({indicator_counts(indicators)})[/]"
            console.print(ioc_title)

            ioc_table = Table(
                "Type", "Value", "Confidence", "Threat Type", "Malware Family", "First Seen",
                box=rich_box.SIMPLE_HEAD, header_style="bold magenta"
            )
            by_type: dict[str, list] = {}
            for ioc in indicators:
                by_type.setdefault(ioc.get("type", "unknown"), []).append(ioc)
            for ioc_type in sorted(by_type):
                for ioc in by_type[ioc_type]:
                    conf     = _confidence_word(ioc.get("confidence"))
                    colour   = {"HIGH": "green", "MED": "yellow", "LOW": "red"}.get(conf)
                    conf_str = f"[{colour}]{conf}[/]" if colour else ""
                    ioc_table.add_row(
                        ioc_type,
                        _defang(ioc_type, ioc.get("value", "")),
                        conf_str,
                        ioc.get("threat_label", ioc.get("description", "")),
                        ioc.get("malware_family", ""),
                        ioc.get("first_seen", ""),
                    )
            console.print(ioc_table)

            # ThreatFox family summary
            family_hits = profile.get("threatfox_family_hits", {})
            if family_hits:
                top = sorted(family_hits.items(), key=lambda x: -x[1])[:5]
                console.print(
                    f"  [dim]Top families: "
                    + ", ".join(f"{k} ({v})" for k, v in top)
                    + "[/]"
                )

        # Detection Resources
        det_repos = _match_detection_repos(profile)
        if det_repos:
            console.print()
            console.print("[bold]Detection Resources[/]")
            console.print(
                "[dim]Curated repos relevant to this actor's techniques and targeted platforms:[/dim]"
            )
            console.print()
            for repo in det_repos:
                tier_badge = "[green]OFFICIAL[/]" if repo.get("tier") == 1 else "[dim]COMMUNITY[/]"
                console.print(
                    f"  [cyan]{repo['name']}[/]  {tier_badge}"
                )
                console.print(f"  [dim]{repo['url']}[/]")
                console.print()

        # Sectors
        sectors = profile.get("sectors", [])
        if sectors:
            console.print()
            console.print(f"[bold]Targeted Sectors:[/] {', '.join(sectors)}")

        # CVEs
        cves = profile.get("cves", [])
        if cves:
            console.print()
            console.print(f"[bold]{CVE_TITLE}[/]")
            ct = Table(*CVE_COLUMNS, box=rich_box.SIMPLE_HEAD, header_style="bold magenta")
            for c in cves:
                ct.add_row(*(Text(value) for value in cve_row(c)))
            console.print(ct)

        # Advisories
        advisories = profile.get("advisories", [])
        if advisories:
            console.print()
            console.print("[bold]CISA Advisories[/]")
            for a in advisories:
                console.print(f"  • [cyan]{a.get('date','')}[/]  {a.get('title','')}")
                if a.get("url"):
                    console.print(f"    [dim]{a['url']}[/]")

        # Recent Intelligence (vendor synthesis)
        vendor_intel = profile.get("vendor_intel", [])
        if vendor_intel:
            console.print()
            console.print("[bold]Recent Intelligence[/]")
            console.print(f"  [dim]Synthesized from {len(vendor_intel)} vendor research articles[/]")
            console.print()
            for item in vendor_intel:
                relevance  = item.get("relevance", 0)
                rel_badge  = (
                    "[green]●[/]" if relevance >= 70 else
                    "[yellow]●[/]" if relevance >= 40 else
                    "[dim]●[/]"
                )
                console.print(
                    f"  {rel_badge} [bold]{item.get('source','')}[/]  "
                    f"[dim]{item.get('date','')}[/]"
                )
                console.print(f"    [dim italic]{item.get('title','')}[/]")
                console.print()
                # Actor-specific synthesis
                actor_sum = item.get("actor_summary", "")
                if actor_sum:
                    for line in textwrap.wrap(actor_sum, 80):
                        console.print(Text(f"    {line}"))
                    console.print()
                for claim in item.get("claims", []):
                    for quote in claim.get("quotes", []):
                        console.print(Text(
                            textwrap.fill(f"“{quote}”", 84, initial_indent="      ",
                                          subsequent_indent="      "),
                            style="dim",
                        ))
                if note := removed_note(item.get("dropped_claims", 0)):
                    console.print(f"      [dim]{note}[/]")
                if item.get("claims"):
                    console.print()
                # Landscape context
                land_sum = item.get("landscape_summary", "")
                if land_sum:
                    console.print(f"    [dim]Context: {escape(textwrap.shorten(land_sum, 120, placeholder='…'))}[/]")
                    console.print()
                if item.get("url"):
                    console.print(f"    [dim]{item['url']}[/]")
                console.print()

        # Campaigns
        campaigns = profile.get("campaigns", [])
        if campaigns:
            console.print()
            console.print("[bold]Campaigns[/]")
            for c in campaigns:
                console.print(Text.assemble("  • ", (c["name"], "cyan"), f"  {period(c)}"))
                if c.get("description"):
                    # Wrap description nicely in terminal
                    wrapped = textwrap.fill(c["description"], width=90,
                                           initial_indent="    ",
                                           subsequent_indent="    ")
                    console.print(Text(wrapped, style="dim"))
                if c.get("url"):
                    console.print(f"    [dim]{c['url']}[/dim]")

        console.print()
        console.print(f"[dim]Generated {_now_utc()}[/]")
        console.print()

    # ------------------------------------------------------------------
    # Plain / fallback
    # ------------------------------------------------------------------

    def _render_plain(self, profile: dict[str, Any]) -> None:
        print(self._build_markdown(profile))

    # ------------------------------------------------------------------
    # Markdown
    # ------------------------------------------------------------------

    def _build_markdown(self, profile: dict[str, Any]) -> str:
        actor    = profile.get("actor_name", "Unknown")
        gid      = profile.get("mitre_group_id", "")
        origin   = profile.get("origin", "Unknown")
        first    = profile.get("first_seen", "Unknown")
        motives  = ", ".join(profile.get("motivations", [])) or "Unknown"
        aliases  = ", ".join(profile.get("aliases", [])) or "—"
        desc     = profile.get("description", "")
        sources  = ", ".join(profile.get("sources_cited", [])) or "unknown"
        techs    = profile.get("techniques", [])
        malware  = profile.get("malware", [])
        camps    = profile.get("campaigns", [])
        sectors  = profile.get("sectors", [])
        cves     = profile.get("cves", [])
        advisories = profile.get("advisories", [])

        L: list[str] = []
        a = L.append

        a(f"# Threat Actor Dossier: {actor}")
        if gid:
            a(f"> MITRE ATT&CK Group ID: **{gid}**")
        a(f"> Generated: {_now_utc()}  |  Sources: {sources}")
        a("")
        # LLM-generated synopsis — shown at the very top if available
        overview = profile.get("actor_overview", "")
        if overview:
            a("## Synopsis")
            a("")
            a(markdown(overview))
            a("")
            for line in evidence_markdown(profile.get("actor_overview_claims", []),
                                          profile.get("actor_overview_dropped", 0)):
                a(line)

        a("## Overview")
        a("")
        a("| Field | Value |")
        a("|---|---|")
        a(f"| **Origin** | {origin} |")
        a(f"| **First Seen** | {first} |")
        a(f"| **Motivations** | {motives} |")
        a(f"| **Also Known As** | {aliases} |")
        a("")

        if desc and not overview:
            a(desc)
            a("")

        if rows := source_rows(profile):
            a("## Source Results")
            a("")
            a("| Source | Result | Detail |")
            a("|---|---|---|")
            for name, status, detail in rows:
                a(f"| {name} | {status} | {markdown(detail)} |")
            a("")
            if note := unused_note(profile):
                a(note)
                a("")

        if techs:
            a("## TTP Table")
            a("")
            a("| Technique ID | Tactic | Name | Confidence | Detection Guidance |")
            a("|---|---|---|---|---|")
            for t in sorted(techs, key=lambda x: x.get("technique_id", "")):
                a(f"| {t.get('technique_id','')} | {t.get('tactic','')} | {t.get('technique_name','')} | {t.get('confidence','low').upper()} | {markdown(guidance(t)) or NO_GUIDANCE} |")
            a("")

            detections = [t for t in techs if t.get("sigma_rules") or t.get("detection")]
            if detections:
                a("## Detection Opportunities")
                a("")
                for d in sorted(detections, key=lambda x: x.get("technique_id", "")):
                    a(f"### {d['technique_id']} — {d.get('technique_name','')}")
                    a("")
                    sigma_rules = d.get("sigma_rules", [])
                    if sigma_rules:
                        a(f"**Sigma Rules ({len(sigma_rules)})**")
                        a("")
                        a("| Rule | Level | Log Source | Condition |")
                        a("|---|---|---|---|")
                        for rule in sigma_rules:
                            title  = rule.get("title", "")
                            url    = rule.get("url", "")
                            title_md = f"[{title}]({url})" if url else title
                            a(
                                f"| {title_md} "
                                f"| {rule.get('level','').upper()} "
                                f"| {rule.get('logsource','')} "
                                f"| {rule.get('condition_summary','')} |"
                            )
                        a("")
                    elif d.get("detection"):
                        a(d["detection"])
                        a("")

        indicators = profile.get("indicators", [])
        if indicators:
            a(f"## Indicators of Compromise ({indicator_counts(indicators)})")
            a("")
            a("| Type | Value | Confidence | Threat Type | Malware Family | First Seen |")
            a("|---|---|---|---|---|---|")
            by_type: dict[str, list] = {}
            for ioc in indicators:
                by_type.setdefault(ioc.get("type", "unknown"), []).append(ioc)
            for ioc_type in sorted(by_type):
                for ioc in by_type[ioc_type]:
                    conf_str = _confidence_word(ioc.get("confidence"))
                    a(
                        f"| {ioc_type} "
                        f"| {_defang(ioc_type, ioc.get('value',''))} "
                        f"| {conf_str} "
                        f"| {ioc.get('threat_label', ioc.get('description',''))} "
                        f"| {ioc.get('malware_family','')} "
                        f"| {ioc.get('first_seen','')} |"
                    )
            family_hits = profile.get("threatfox_family_hits", {})
            if family_hits:
                a("")
                top = sorted(family_hits.items(), key=lambda x: -x[1])[:8]
                a(f"> **ThreatFox family hits:** {', '.join(f'{k} ({v})' for k,v in top)}")
            a("")

        # Detection Resources
        det_repos = _match_detection_repos(profile)
        if det_repos:
            a("## Detection Resources")
            a("")
            a(
                "> Curated detection repositories relevant to this actor's "
                "techniques and targeted platforms. "
                "Full Sigma rule coverage is in the Detection Opportunities section above."
            )
            a("")
            a("| Resource | Platform | Type | Link |")
            a("|---|---|---|---|")
            for repo in det_repos:
                tier_label = "Official" if repo.get("tier") == 1 else "Community"
                a(
                    f"| {repo['name']} "
                    f"| {repo.get('platform','').title()} "
                    f"| {tier_label} "
                    f"| [{repo['url']}]({repo['url']}) |"
                )
            a("")

        if sectors:
            a("## Targeted Sectors")
            a("")
            for s in sectors:
                a(f"- {s}")
            a("")

        if cves:
            a(f"## {CVE_TITLE}")
            a("")
            a(f"| {' | '.join(CVE_COLUMNS)} |")
            a("|---" * len(CVE_COLUMNS) + "|")
            for c in cves:
                a(f"| {' | '.join(markdown(value) for value in cve_row(c))} |")
            a("")

        if advisories:
            a("## CISA Advisories")
            a("")
            for adv in advisories:
                url_part = f" — [{adv['url']}]({adv['url']})" if adv.get("url") else ""
                a(f"- **{adv.get('date','')}** {adv.get('title','')}{url_part}")
            a("")

        if malware:
            a("## Associated Malware / Tools")
            a("")
            a("| Name | Type | Description |")
            a("|---|---|---|")
            for m in malware:
                desc_short = textwrap.shorten(m.get("description",""), 120, placeholder="…")
                a(f"| {m.get('name','')} | {m.get('type','')} | {desc_short} |")
            a("")

            # Full descriptions below the table for any malware with descriptions
            detailed = [m for m in malware if m.get("description","").strip()]
            if detailed:
                a("### Malware Details")
                a("")
                for m in detailed:
                    a(f"**{m.get('name','')}** ({m.get('type','unknown')})")
                    a("")
                    a(m["description"].strip())
                    a("")

        vendor_intel = profile.get("vendor_intel", [])
        if vendor_intel:
            a("## Recent Intelligence")
            a("")
            a(f"> Synthesized from {len(vendor_intel)} vendor research articles using AI. Every statement is matched to a quote.")
            a("")
            for item in vendor_intel:
                relevance = item.get("relevance", 0)
                rel_label = "HIGH" if relevance >= 70 else "MEDIUM" if relevance >= 40 else "LOW"
                a(f"### {item.get('source','')} — {item.get('date','')}  `{rel_label} relevance`")
                a("")
                a(f"**[{item.get('title','')}]({item.get('url','')})**")
                a("")
                actor_sum = item.get("actor_summary", "")
                if actor_sum:
                    a(markdown(actor_sum))
                    a("")
                land_sum = item.get("landscape_summary", "")
                if land_sum:
                    a(f"*Landscape context: {markdown(land_sum)}*")
                    a("")
                for line in evidence_markdown(item.get("claims", []), item.get("dropped_claims", 0)):
                    a(line)
            a("")

        if camps:
            a("## Campaigns")
            a("")
            for c in camps:
                when = f" ({period(c)})" if period(c) else ""
                url_md = f" — [ATT&CK]({c['url']})" if c.get("url") else ""
                a(f"### {c['name']}{when}{url_md}")
                a("")
                if c.get("description"):
                    a(c["description"].strip())
                    a("")
            a("")

        return "\n".join(L)


def _slugify(name: str) -> str:
    return name.lower().replace(" ", "_").replace("/", "_")


def _canonical_slug(profile: dict) -> str:
    """
    Build the output filename slug using the canonical actor name from
    ALIAS_TABLE so --actor "Fancy Bear" always produces apt28.md regardless
    of how the actor was typed. Falls back to profile actor_name if not found.
    """
    actor_name = profile.get("actor_name", "unknown")
    try:
        from collectors.cisa_advisories import ALIAS_TABLE
        name_lower = actor_name.lower()
        for canonical, aliases in ALIAS_TABLE.items():
            if canonical.lower() == name_lower or name_lower in aliases:
                return _slugify(canonical)
    except Exception:
        pass
    return _slugify(actor_name)


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

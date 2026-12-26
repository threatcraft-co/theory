"""A dossier must not blame an actor for something its sources do not say, or hide a silent source."""

from __future__ import annotations

import json
import logging
import threading

import pytest

import theory._cli as cli
from collectors import mitre_attack
from reporters import common
from reporters.dossier import DossierReporter
from reporters.html_reporter import HtmlReporter
from theory import source_status, sources


def _ref(attack_id):
    return [{"source_name": "mitre-attack", "external_id": attack_id}]


def _uses(target, description):
    return {"type": "relationship", "id": f"relationship--{target}", "relationship_type": "uses",
            "source_ref": "intrusion-set--1", "target_ref": target, "description": description}


BUNDLE = {"type": "bundle", "objects": [
    {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT28", "aliases": ["APT28"],
     "description": "A group.(Citation: Some Report (2018))", "external_references": _ref("G0007")},
    {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Exploit Public-Facing Application",
     "description": "Run <code>net use</code> [here](https://example.com). Often MySQL"
                    "(Citation: NVD CVE-2016-6662) or CVE-2014-7169.",
     "external_references": _ref("T1190"), "kill_chain_phases": [{"phase_name": "initial-access"}]},
    _uses("attack-pattern--1", "APT28 has exploited CVE-2015-1701.(Citation: NVD CVE-2000-0001)"),
    {"type": "tool", "id": "tool--1", "name": "certutil", "description": "Handles CVE-2001-0001."},
    _uses("tool--1", "APT28 ran certutil."),
    {"type": "malware", "id": "malware--1", "name": "CHOPSTICK", "description": "A backdoor."},
    _uses("malware--1", ""),
    {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1", "name": "Watch web servers",
     "x_mitre_analytic_refs": ["x-mitre-analytic--1"]},
    {"type": "x-mitre-analytic", "id": "x-mitre-analytic--1", "name": "Analytic 1",
     "description": "A shell started by a web server.", "x_mitre_platforms": ["Linux"]},
    {"type": "relationship", "id": "relationship--d", "relationship_type": "detects",
     "source_ref": "x-mitre-detection-strategy--1", "target_ref": "attack-pattern--1"},
]}


@pytest.fixture
def run(tmp_path, monkeypatch, repo_config):
    """The real pipeline over a small ATT&CK bundle. No network and no AI."""
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(BUNDLE))
    monkeypatch.setattr(mitre_attack, "BUNDLE_PATH", path)
    monkeypatch.setattr("collectors.intelligence_synthesizer.load_provider", lambda: None)

    def go(*names, **kwargs):
        return cli.run(actor="APT28", sources=list(names), output="json", save=False, quiet=True,
                       no_graph=True, **kwargs)
    return go


def status_of(profile):
    return {e["source"]: (e["status"], e["detail"]) for e in profile["source_status"]}


def test_only_cves_the_actor_is_said_to_use(run):
    profile = run("mitre")
    assert [c["cve_id"] for c in profile["cves"]] == ["CVE-2015-1701"]
    assert profile["cves"][0]["mitre_references"] == ["T1190"]


def test_tools_are_not_called_malware(run):
    assert {m["name"]: m["type"] for m in run("mitre")["malware"]} == {"certutil": "tool", "CHOPSTICK": "malware"}


def test_text_has_no_markup_or_citations_and_guidance_is_filled(run):
    profile = run("mitre")
    technique = profile["techniques"][0]
    assert technique["description"] == "Run net use here. Often MySQL or CVE-2014-7169."
    assert profile["description"] == "A group."
    assert technique["detection_guidance"] == "Watch web servers. Linux: A shell started by a web server."
    # Advice is not coverage: only a rule closes a gap.
    assert not technique["detection"]
    assert all(phase["detection_gap"] for phase in profile["correlations"]["kill_chain"])


def test_every_requested_source_says_what_happened(run, monkeypatch):
    real = cli._collect_and_map

    def collect(actor, key):
        if key == "cisa":
            logging.getLogger("collectors.cisa").warning("feed answered 403")
        return None if key in {"cisa", "misp_galaxy"} else real(actor, key)

    monkeypatch.setattr(cli, "_collect_and_map", collect)
    status = status_of(run("mitre", "misp_galaxy", "cisa", "otx", "vuldb", "vendor", "threatfox"))
    assert status["mitre"] == ("used", "1 technique, 2 malware and tools, 1 CVE")
    assert status["misp_galaxy"][0] == "nothing"
    assert status["cisa"] == ("failed", "feed answered 403")
    assert status["otx"][0] == status["threatfox"][0] == "skipped"
    assert "theory keys set OTX_API_KEY" in status["otx"][1]
    assert status["vuldb"][0] == "skipped"
    assert "LLM provider" in status["vendor"][1]


def test_vendor_articles_reach_the_dossier(run, monkeypatch):
    class Provider:
        name, available = "test", True

    class Synthesizer:
        def __init__(self, provider):
            pass

        def synthesize_batch(self, articles, **kwargs):
            return [{"title": a["title"], "url": a["url"]} for a in articles]

        def synthesize_overview(self, **kwargs):
            return None

    monkeypatch.setattr("collectors.intelligence_synthesizer.load_provider", Provider)
    monkeypatch.setattr("collectors.intelligence_synthesizer.IntelligenceSynthesizer", Synthesizer)
    monkeypatch.setattr("collectors.vendor_intel.VendorIntelCollector.collect",
                        lambda self, **kwargs: [{"title": "APT28 again", "url": "https://example.com"}])
    profile = run("mitre", "vendor")
    assert [i["title"] for i in profile["vendor_intel"]] == ["APT28 again"]
    assert status_of(profile)["vendor"] == ("used", "1 articles")


def test_another_dossier_running_at_once_is_not_blamed():
    log = source_status.RunLog()
    with log.collecting("mitre"):
        other = threading.Thread(target=lambda: logging.getLogger("x").error("not mine"))
        other.start()
        other.join()
    assert log.entries[0]["status"] == "nothing"


def test_partial_failures_are_shown_with_the_data():
    log = source_status.RunLog()
    profile = {}
    with log.enriching("threatfox", profile):
        profile["threatfox_ioc_count"] = 4
        logging.getLogger("x").warning("2 of 5 families could not be queried")
    assert log.entries[0]["detail"] == "4 indicators. Not complete: 2 of 5 families could not be queried"


def test_every_source_can_be_run_the_way_it_is_registered():
    """`vendor` was registered as a collector, and has no query()."""
    for spec in sources.SOURCES:
        if spec.kind == "enricher":
            assert spec.unavailable or spec.key in source_status._ENRICHED, spec.key
        else:
            assert hasattr(cli._load_class(cli.SUPPORTED_SOURCES[spec.key]), "query"), spec.key


@pytest.mark.parametrize(("cve", "expected"), [
    ({"cve_id": "CVE-1", "kev_confirmed": True, "kev_date_added": "2022-03-03", "kev_vendor": "Microsoft",
      "kev_product": "Win32k", "sources": ["mitre_attack", "cisa_kev"], "mitre_references": ["T1068"]},
     ("CVE-1", "Win32k", "Microsoft", "2022-03-03", "mitre_attack (T1068)")),
    ({"cve_id": "CVE-2", "kev_confirmed": False, "sources": ["cisa"]}, ("CVE-2", "", "", "Not listed", "cisa")),
    ({"cve_id": "CVE-3", "date_added": "2021-01-01", "product": "P", "vendor": "V"},
     ("CVE-3", "P", "V", "2021-01-01", "")),
    ({"cve_id": "CVE-4"}, ("CVE-4", "", "", "Not checked", "")),
])
def test_vulnerability_rows(cve, expected):
    assert common.cve_row(cve) == expected


def test_reports_show_results_dates_and_untrusted_text_safely(capsys):
    profile = {
        "actor_name": "APT28", "source_status": [
            {"source": "otx", "status": "failed", "detail": "<img src=x> | [bold]"}],
        "campaigns": [{"name": "C", "first_seen": "2022-02-01T05:00:00.000Z", "last_seen": "2024-11-01T04:00:00.000Z"}],
        "malware": [{"name": "M", "type": "tool", "description": "Uses [/red] brackets."}],
        "indicators": [{"type": "ip", "value": "203.0.113.5", "sources": ["alienvault_otx", "urlhaus"]}],
    }
    text = DossierReporter()._build_markdown(profile)
    page = HtmlReporter().build(profile)
    DossierReporter().render(profile)
    terminal = capsys.readouterr().out
    for report in (text, page, terminal):
        assert "2022-02 – 2024-11" in report and "T05:00" not in report
        assert "Failed" in report and "Not selected for this dossier" in report
    assert "<img" not in page and "\\<img" in text
    assert "[/red]" in terminal
    assert "alienvault_otx: 1, urlhaus: 1" in text


def test_page_selects_what_was_set_up(monkeypatch):
    assert sources.suggested_sources() == set(sources.DEFAULT_SOURCES)
    for name in ("OTX_API_KEY", "VULDB_API_KEY", "GREYNOISE_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(name, "test")
    from theory.paths import cache_path
    cache_path("sigma-repo").mkdir(parents=True)
    assert sources.suggested_sources() == {*sources.DEFAULT_SOURCES, "otx", "sigma"}


def test_otx_reports_about_someone_else_are_left_out(monkeypatch):
    from collectors.alienvault_otx import AlienVaultOTXCollector

    monkeypatch.setenv("OTX_API_KEY", "test")
    monkeypatch.setattr(AlienVaultOTXCollector, "_get", lambda self, url, cache_key=None: {
        "results": [{"id": "1", "name": "Unrelated phishing kit"}], "id": "1", "name": "Unrelated phishing kit",
        "indicators": [{"type": "IPv4", "indicator": "203.0.113.5"}]})
    assert AlienVaultOTXCollector().collect("APT28") is None

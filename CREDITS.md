# Credits

THEORY is original work by [Threatcraft](https://github.com/threatcraft-co), built from scratch. No existing repositories were forked. The following data sources, APIs, libraries, and tools made it possible.

---

## Threat Intelligence Data Sources

**[MITRE ATT&CK](https://attack.mitre.org/)**
The foundational framework THEORY is built around. TTP data, technique descriptions, actor profiles, campaigns, and malware relationships are sourced from the ATT&CK STIX bundle, published by The MITRE Corporation under the [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) license. THEORY is not affiliated with or endorsed by MITRE.

**[CISA Cybersecurity Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories)**
Advisories and actor attribution data from the U.S. Cybersecurity and Infrastructure Security Agency, a U.S. government agency. Content is in the public domain.

**[CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**
Vulnerabilities confirmed as exploited, with a ransomware flag. Read from CISA's own [data repository](https://github.com/cisagov/kev-data). Used to mark CVEs in dossiers.

**[Malpedia](https://malpedia.caad.fkie.fraunhofer.de/)**
Malware family database maintained by Fraunhofer FKIE. Used for malware descriptions, aliases, and YARA rule counts. Accessed via their public API.

**[AlienVault OTX](https://otx.alienvault.com/)**
Threat intelligence pulses and IOC data from the Open Threat Exchange, now run by LevelBlue (formerly AT&T Cybersecurity). Accessed via their free public API.

**[SigmaHQ](https://github.com/SigmaHQ/sigma)**
Community detection rules mapped to ATT&CK techniques. Maintained by the Sigma project contributors. Published under the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License). THEORY clones the SigmaHQ repository locally and queries it offline — no Sigma rules are redistributed. The recorded attack logs that SigmaHQ publishes beside its rules are what `theory test-rules` and `theory coverage` run rules against. `theory save-rule` copies a rule into your own repository; the licence asks you to keep its author named.

**[Yara-Rules](https://github.com/Yara-Rules/rules)**
Community file and memory detection rules, matched to malware family names. THEORY clones this repository locally and queries it offline, mirroring the SigmaHQ architecture — no rules are redistributed. Published under GPL-2.0.

**[ThreatFox](https://threatfox.abuse.ch/)**
IOC database from abuse.ch. Used for malware-attributed indicators of compromise. Accessed via their free API (requires a free `auth.abuse.ch` key).

**[MalwareBazaar](https://bazaar.abuse.ch/)**
Malware sample hash database (SHA256/MD5/SHA1) from abuse.ch, queried by malware family. Accessed via their free API (requires a free `auth.abuse.ch` key, shared with ThreatFox and URLhaus).

**[URLhaus](https://urlhaus.abuse.ch/)**
Active and historical malware distribution URL database from abuse.ch. Accessed via their free API (shared `auth.abuse.ch` key).

**[GreyNoise](https://www.greynoise.io/)**
IP enrichment distinguishing targeted activity from internet background noise. Accessed via the GreyNoise Community API (free tier, registration required).

**[AbuseIPDB](https://www.abuseipdb.com/)**
Community-sourced IP abuse reporting and reputation scoring. Accessed via their free API tier.

**[Shodan InternetDB](https://internetdb.shodan.io/)**
Free, keyless lookup service run by Shodan — open ports, hostnames, CPEs, and known CVEs currently associated with an IP. Distinct from Shodan's paid search API, which THEORY does not use or require.

**[urlscan.io](https://urlscan.io/)**
Public scan-history search for domains and URLs — prior verdicts, resolved IP/country. THEORY only reads existing public scan results via the free search endpoint; it never submits anything for scanning.

**[VulDB](https://vuldb.com/)**
Vulnerability database with threat actor data. THEORY has a collector for it, but skips it until it uses that actor data.

**[NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/)**
CVSS scores and vectors, CWE classification, and reference links for CVEs. A U.S. government resource; content is in the public domain. Accessed via the free NVD API.

**[MISP Galaxy](https://github.com/MISP/misp-galaxy)**
Threat-actor cluster data — 1,000+ actors with synonyms, country attribution, and MITRE Group ID cross-references. Maintained by the MISP Project and contributors, published under [CC0 1.0](https://github.com/MISP/misp-galaxy/blob/main/LICENSE). Queried live as the `misp_galaxy` source, and used with MITRE ATT&CK to build THEORY's own actor table, `theory/data/actors.yaml`.

**[CIRCL MISP OSINT feed](https://www.circl.lu/)**
Event-level indicators and campaign context from the Computer Incident Response Center Luxembourg's public OSINT MISP instance. Accessed via their free public feed.

---

## Fonts

**[Instrument Sans](https://github.com/Instrument/instrument-sans)**
The web UI's text font, by the Instrument Sans Project Authors. Shipped unchanged under the [SIL Open Font License 1.1](server/static/fonts/instrument-sans-LICENSE.txt).

The THEORY logo and the sign-in page headings are Threatcraft artwork, stored as shapes.

---

## Vendor Intelligence Feeds

THEORY's vendor intelligence feature aggregates 50 publicly available RSS feeds from security research blogs including Mandiant, Google TAG, Unit 42 (Palo Alto Networks), Microsoft MSTIC, CrowdStrike, Cisco Talos, Recorded Future, Kaspersky GReAT (Securelist), Check Point Research, SentinelOne Labs, Elastic Security Labs, Proofpoint, Wiz, Datadog Security Labs, Sophos, The DFIR Report, Red Canary, Krebs on Security, Bleeping Computer, and others.

All articles are fetched from their original sources and attributed by name and URL in every dossier. THEORY does not republish articles. It writes AI summaries with a link to the original, and shows the short quotes that each statement rests on. All rights to original articles remain with their respective publishers.

---

## Python Libraries

| Library | Author / Maintainer | License | Use in THEORY |
|---|---|---|---|
| [Rich](https://github.com/Textualize/rich) | Will McGugan / Textualize | MIT | Terminal output |
| [python-dotenv](https://github.com/theskumar/python-dotenv) | Saurabh Kumar | BSD-3-Clause | Reading `.env` |
| [PyYAML](https://github.com/yaml/pyyaml) | Kirill Simonov | MIT | Configuration files and Sigma rules |
| [python-dateutil](https://github.com/dateutil/dateutil) | Gustavo Niemeyer et al. | Apache 2.0 / BSD | Date parsing across source formats |
| [defusedxml](https://github.com/tiran/defusedxml) | Christian Heimes | PSF License | Safe XML parsing of RSS feeds and CISA advisories |
| [keyring](https://github.com/jaraco/keyring) | Jason R. Coombs | MIT | API keys in the system keychain |
| [FastAPI](https://github.com/fastapi/fastapi) | Sebastián Ramírez | MIT | Web page (`theory serve`) |
| [uvicorn](https://github.com/Kludex/uvicorn) | Tom Christie and contributors | BSD-3-Clause | Server for the web page |
| [sse-starlette](https://github.com/sysid/sse-starlette) | sysid | BSD-3-Clause | Live progress on the web page |
| [pySigma](https://github.com/SigmaHQ/pySigma) | Thomas Patzke / SigmaHQ | LGPL-2.1 | Parsing Sigma rules for rule testing |
| [google-re2](https://github.com/google/re2) | The RE2 Authors | BSD-3-Clause | Pattern matching that a hostile rule cannot hang |

These are the packages THEORY uses directly. `requirements/app.lock` lists every package that is installed, including the ones these depend on.

Standard library modules (`concurrent.futures`, `sqlite3`, `hashlib`, `urllib`, `json`, `re`, `argparse`, `logging`, and others) are part of the Python standard library, maintained by the Python Software Foundation under the PSF License.

---

## LLM Providers

None are required to run THEORY. They are used for the `vendor` source, overviews, executive summaries, playbook advice and `theory ask`. Only a local model is used unless you allow a hosted one.

- **[Anthropic Claude](https://www.anthropic.com/)** — via the Anthropic Messages API
- **[OpenAI](https://openai.com/)** — via the OpenAI Chat Completions API
- **[Ollama](https://ollama.com/)** — for fully local, offline inference

THEORY was developed with assistance from **Claude** (Anthropic), which helped design the architecture, write and debug code across all phases — including the v2.0 persistent correlation graph, multi-axis queries, tool-calling `theory ask`, change tracking, new collectors, rule testing, accounts and the web page — and draft documentation throughout the project.

---

## Development Tools

**[Python](https://www.python.org/)** — Python Software Foundation License
**[pytest](https://pytest.org/)** — MIT License
**[pytest-cov](https://github.com/pytest-dev/pytest-cov)** — MIT License
**[ruff](https://github.com/astral-sh/ruff)** — MIT License
**[pip-audit](https://github.com/pypa/pip-audit)** — Apache 2.0 — supply-chain vulnerability scanning in CI
**[stix2](https://github.com/oasis-open/cti-python-stix2)** — BSD-3-Clause — checks STIX output in the tests
**[httpx2](https://github.com/pydantic/httpx2)** — BSD-3-Clause — used by the web server tests
**[uv](https://github.com/astral-sh/uv)** — MIT or Apache 2.0 — builds the lock files
**[pre-commit](https://github.com/pre-commit/pre-commit)** — MIT License — checks before each commit
**[gitleaks](https://github.com/gitleaks/gitleaks)** — MIT License — secret scanning before each commit
**[git](https://git-scm.com/)** — GPL-2.0
**[git-filter-repo](https://github.com/newren/git-filter-repo)** — MIT License — used to sanitize repository history before public release

---

## Inspiration

THEORY was built in the spirit of the open-source security community — the analysts, researchers, and engineers who publish their work freely so that everyone can build better defenses. Special thanks to the maintainers of every data source and library listed above for keeping their work public and free.

---

*THEORY is not affiliated with, endorsed by, or sponsored by any of the organizations listed above.*

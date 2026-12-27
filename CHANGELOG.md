# Changelog

All notable changes to THEORY are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

- Dossiers list what each source did: used, no data, failed or skipped, with the reason. The web UI
  shows failed and skipped sources when a dossier finishes.
- Techniques show ATT&CK's detection advice when there is no public rule for them. ATT&CK 18 moved it,
  so the column was empty.
- `./setup.sh` installs THEORY from a fresh clone. It then runs `theory setup`, which checks
  packages, data, settings and API keys, and offers to download or enter what is missing.
  `--check` only reports.
- `theory serve` can require sign-in, with Admin, Analyst and Viewer roles. `theory users add NAME
  --role admin` turns it on. Admins manage people and see recent activity on the Settings page.
  Without accounts it works as before.
- `theory serve --public-url https://theory.example.com` accepts requests for one HTTPS address, for
  use behind a Cloudflare Tunnel. THEORY still listens only on this machine, and sign-in must be on.
- `theory test-rules PATH` runs Sigma rules against SigmaHQ's recorded attack logs, offline.
- `theory coverage --actor NAME [--rules PATH]` separates techniques with a rule that fired on a
  recorded attack from techniques where a rule merely exists, and suggests proven public rules.
  Both need the new `detect` extra.
- `theory save-rule --actor NAME --technique ID --repo PATH` commits a proven rule and its evidence
  to a new branch of a local Git repository. It never pushes or changes checked-out files.

### Security

- AI statements are shown only if they match a quote from their source. THEORY looks the quote up
  itself, removes statements that fail, and shows the quotes and the number removed in reports.
  This covers article summaries, the overview, `--output exec` and `theory ask`. AI advice in
  playbooks and executive summaries is labelled, and cannot name an indicator, CVE or technique
  that is not in THEORY's data.
- Every dependency can be installed at an exact, hash-checked version from `requirements/app.lock`.
  The README's install steps and CI now use the lock files.
- The web server accepts requests only from its own page. It used to accept any page served from
  this machine, on any port. Every API route now needs a declared permission, or it is refused.
- API responses are marked `no-store`, so a cache in front of THEORY never keeps a dossier.
- The limit on wrong passwords no longer believes an `X-Forwarded-For` header from another program.
- API keys are kept in the system keychain. `theory keys set NAME` saves one, `theory keys import`
  moves existing keys out of `.env`, and the web UI's Settings page saves there too. `.env` still
  works. Keys in `.env` are no longer passed on to programs THEORY starts.
- Every outbound request goes through `theory.safe_http`. It refuses private, loopback and
  cloud-metadata addresses (checked on the address actually connected to), refuses non-https
  redirects, and drops API keys and cookies when a redirect leaves the original site.
- `theory ask` marks lookup results as untrusted text before the model sees them.
- `THEORY_LLM=local` no longer contacts an `OLLAMA_HOST` on another machine. Set
  `THEORY_LLM=cloud` to use one.
- The web UI sends a strict content security policy: only the script THEORY shipped can run. The
  `/api/docs` page is gone, because it loaded scripts from a public CDN.
- GitHub Actions are pinned to exact commits. The unused `requests` dependency was removed.

### Changed

- The web UI selects the sources you saved a key for, and the rule libraries you downloaded. Sources
  that pass indicators on to a third party, and the AI vendor source, stay yours to choose.
- `vuldb` is skipped. It searched for the actor's name in VulDB's vulnerability list, which does not
  show that the actor used a vulnerability. It had never been connected to dossiers.
- The sign-in page has a new design with the THEORY logo, which is now in the header too.
- Reports no longer call a technique covered because a public rule exists. The dossier meter now
  reads "Public rules available", and the `--detection-path` report says it compares tags only.
- Three vendor feeds that were configured as `http://` now use `https://`.
- The documentation matches the current code. Corrected on the way: a Claude or OpenAI key alone does
  not turn on AI, `--output all` leaves out the playbook, executive summary and draft rules, and JSON
  and STIX files hold real indicator values, like the CSV.

### Fixed

- Dossiers blamed actors for vulnerabilities that ATT&CK only names as general examples, and missed
  the ones it says the actor exploited. For APT28, three of the four listed were wrong.
- The vulnerability table was titled as CISA's exploited list whatever it held, and its product,
  vendor and date columns were empty. It now says which entries CISA lists, and who linked them.
- The `vendor` source always failed.
- Public tools such as certutil and Mimikatz were listed as malware.
- When no OTX report mentioned the actor, OTX reports about others were used instead.
- Descriptions contained ATT&CK's citation marks and HTML tags, and campaign dates were timestamps.
- Without the ATT&CK data THEORY reported "attackcti not installed", which was not the problem. It
  now names the command that downloads the data, and the web UI shows the same message.
- Dossiers with STIX or "All Formats", the default, failed in the web UI.
- A dossier failed, in the terminal too, when a source other than abuse.ch supplied indicators.
- An article about two actors gave the second one the first one's cached AI summary.
- On wide windows the sign-in form was pushed down and its button was out of view.
- The package's licence is declared in the current format. setuptools stops accepting the old one in
  February 2027, which would have broken installing THEORY.
- `--update-bundles`, `theory diff`, coverage-gap reports, Sigma skeletons and the web UI now
  use the same directories as the rest of THEORY. Outside a repo checkout they used the working
  directory, so a refresh downloaded files that later runs never read.
- An unreadable correlation graph is kept as `graph.json.corrupt-<time>`. The next run used to
  overwrite it with an empty graph, losing all recorded history.
- The Delete button on the Settings page works. The server was refusing every delete.
- CI installs the web UI dependencies. The server security tests were being skipped.

## [2.0.0] — 2026-10-14

v2.0 turns THEORY from a stateless report generator into a tool with memory: every
`--actor` run now feeds a persistent correlation graph that later runs and standalone
queries can draw on, THEORY can answer questions in plain English grounded only in
its own local data, and it can track what changed for an actor over time — including
watching continuously. Also closes out the IOC-enrichment surface with two more
keyless sources and fixes a long-standing confidence-scoring bug.

The headline fix is **actor identity and attribution**: `--actor` now resolves by exact match
to a pinned ATT&CK group, and every indicator carries how strongly it belongs to the actor
(actor / family / shared_tool). Those change what a dossier *means*, not just what is in it.

### Added

- **Persistent correlation graph** (`processors/graph.py`) — every `--actor` run now
  folds its actors, indicators, techniques, malware, CVEs, and campaigns into a
  typed, bidirectional graph persisted at `output/graph/graph.json`. Unlike a single
  dossier, the graph accumulates across every run you've ever made, so it can answer
  questions no single run could. Disable with `--no-graph`.
- **Multi-axis cross-run queries** — `--ioc`, `--technique`, `--attack-type`, and
  `--cve` each work two ways:
  - **Standalone** (no `--actor`): `theory --ioc 1.1.1.1` — what does THEORY know
    about this entity, across every past run?
  - **Combined with `--actor`**: `theory --actor APT28 --ioc 1.1.1.1` — is this
    specific actor connected to this entity, in anything THEORY has ever recorded?
    This is one question, not two reports stapled together — it checks for a direct
    edge first, then a shared one-hop "bridge" node (e.g. both link to the same
    malware family).
  - `--attack-type` (e.g. `ransomware`, `espionage`, `financial`) is deliberately
    grounded in two fields THEORY already collects reliably — actor motivations and
    malware type — rather than a separate, hand-built attack-pattern taxonomy that
    would be easy to get subtly wrong.
  - `--cve` completes the correlation set the 1.1.0 VulDB addition was seeded for.
- **`theory ask "<question>"`** — a provider-agnostic, tool-calling LLM layer
  (`collectors/intelligence_agent.py`) that answers questions using ONLY what
  THEORY has actually recorded: the persistent graph and your personal research
  notes. It never answers from the model's own training data passed off as current
  intel. Works with any configured provider (Claude, OpenAI, Ollama) via a simple
  `TOOL: <name> <argument>` text protocol layered on top of the existing
  `complete()` interface — no provider-specific tool-calling API required, so it's
  fully testable offline. Five tools: `query_ioc`, `query_technique`, `query_actor`,
  `query_cve`, `query_personal`.
- **`theory diff`** — change tracking across runs, with one free step of history:
  `JsonReporter.save()` now rotates the previous `{actor}.json` to
  `{actor}.previous.json` before writing, so `theory diff --actor APT28` works
  immediately after any two `--output json` (or `all`) runs, no new storage format
  or opt-in flag required. `theory diff --from old.json --to new.json` compares any
  two profile files directly. Reports added/removed techniques, malware, indicators,
  CVEs, campaigns, and confidence-level changes.
- **`--watch` / `--watch-interval`** — re-runs an actor query on a timer (default
  hourly) and reports only what changed since the last check, using the same
  diffing engine as `theory diff`, but in-memory across iterations of one session
  (kept deliberately separate from `theory diff`'s disk-based comparison, so each
  stays independently testable). Runs until interrupted with Ctrl+C.
- **`--output sigma-skeleton`** — generates a draft Sigma rule skeleton
  (`processors/sigma_skeleton.py`) for every technique the detection-coverage
  analysis flags as a gap. These are deliberately boilerplate-only: title, a fresh
  rule ID, status, ATT&CK tags, and references are pre-filled from the actor
  profile, but `logsource` and `detection.selection` are left as explicit `TODO`
  markers. THEORY has no way to know your actual log sources or field names, and
  fabricating plausible-looking detection logic would be worse than leaving it
  blank — an analyst starts from "here's the shape" instead of a blank file, not
  from invented logic they might trust too readily.
- **Shodan InternetDB collector** (`shodan_internetdb`) — free, keyless IP
  enrichment (open ports, hostnames, CPEs, known CVEs currently associated with an
  IP). Distinct from the paid Shodan API (never implemented — see "Removed"
  below) — InternetDB is a deliberately stripped-down, free, no-auth lookup
  service Shodan runs for exactly this use case.
- **urlscan.io collector** (`urlscan_io`) — free, keyless public scan-history
  lookups for domain/URL indicators: has anyone already scanned this, what did it
  resolve to (IP/country), and was it flagged malicious. Only ever reads existing
  public scans — THEORY never submits an indicator for scanning, which would both
  require a key and leak the indicator to a third party. An optional
  `URLSCAN_API_KEY` raises the rate limit but is never required.
- **`--cve ID`** flag and `query_cve()` — see "Multi-axis cross-run queries" above.
- **`theory --version`** — prints the installed version, for bug reports (SECURITY.md already asked for it).
- **New offline tests** across the graph, personal research redirect, LLM
  tool-calling, diff engine, watch mode, Sigma skeleton generator, and the two new
  IP/domain enrichment collectors.

### Fixed — actor identity

Actor resolution searched a MISP-derived alias set and returned the first
ATT&CK group that intersected it. MISP synonym lists merge groups ATT&CK
tracks separately, so eight well-known actors resolved to the wrong group,
and every technique, malware family, detection-coverage figure and graph
edge downstream inherited the error silently:

| `--actor` | Returned | Correct |
|---|---|---|
| `Lazarus Group` | APT38 (G0082) | Lazarus Group (G0032) |
| `APT41` | APT17 (G0025) | APT41 (G0096) |
| `Winnti Group` | APT17 (G0025) | Winnti Group (G0044) |
| `APT35` / `Charming Kitten` | CURIUM (G1012) | Magic Hound (G0059) |
| `Carbanak` | FIN7 (G0046) | Carbanak (G0008) |
| `APT30` | Naikon (G0019) | APT30 (G0013) |
| `Moonstone Sleet` | APT38 (G0082) | Moonstone Sleet (G1036) |

Resolution is now exact-match against curated identity names with a pinned
ATT&CK id, and text matching uses word boundaries over a filtered alias
set. `--actor a`, `--actor APT123` and `--actor Spider` previously each
produced a confident, saved dossier (APT1, APT1, WOLF SPIDER); they now
exit with suggestions. `--allow-unknown` covers genuinely new actors.

### Fixed — failed requests were cached as "no data"

Several collectors turned *any* failure into "the source has nothing on this"
and cached it, so one bad minute silently blanked an indicator for days:

| Source | What was cached on a timeout / 429 / 5xx | For how long |
|---|---|---|
| GreyNoise | `classification: unknown` | 7 days |
| AbuseIPDB | `abuse_confidence_score: -1` | 3 days |
| ThreatFox, URLhaus, MalwareBazaar | `[]` (no IOCs) | 24 hours |
| urlscan.io, Shodan InternetDB | empty result | 24 hours |

Rate limits were the worst case. GreyNoise's Community tier allows about 50
lookups a week; the collector logged "stopping enrichment", did not stop, and
cached every remaining IP as "unknown" for a week. abuse.ch reports a revoked
or invalid Auth-Key as an HTTP 200 with a `query_status` string, which
ThreatFox and URLhaus read as "no results" and cached.

Only a real answer is cached now. A 404 / `no_results` is remembered as a
miss; timeouts, 429s, 5xx, bad keys and error replies are not cached and are
retried next run. A 429 stops the run, three failures in a row stop the run
(an offline machine now fails in seconds, not minutes), and a run that was cut
short logs one warning saying so.

A remembered miss is also now left out of the results consistently. Before,
the run that created it did not annotate the IP but every later run did, with
a sentinel value, so the same IP was annotated or not depending on cache
state.

On upgrade, existing cache files for these sources are ignored and refetched
once (the cache format changed).

### Fixed — spurious "attackcti not installed" warning

`collectors/mitre_attack.py` logged a WARNING at import time whenever the
optional `attackcti` package was absent, which is the normal setup (the local
ATT&CK bundle is used instead). Every dossier started with a scary line about
a package nobody needed. It is now a debug message; the error for "no bundle
and no attackcti" is unchanged.

### Fixed — personal-research redirect location

The redirect file's location was worked out once, when the module was
imported, so a long-running process (`theory serve`, `--watch`) or a changed
working directory could read and write the wrong place. It is now resolved
each time it is needed.

### Fixed — private-IP filtering

GreyNoise and AbuseIPDB decided "private" with string prefixes.
`startswith("172.2")` matched public space (172.2.0.0/16 and
172.200.0.0-172.255.255.255), so those IPs were never enriched, and malformed
strings were sent to the API and spent quota on a guaranteed miss. CGNAT,
multicast and documentation ranges were missed. All three IP collectors now
share one `is_public_ip()` built on `ipaddress`. IPs in the previously skipped
public ranges are now enriched, so a run may spend slightly more quota.

### Fixed — attribution

Indicators for shared tooling (Cobalt Strike, Mimikatz, PsExec) were
collected and reported as the actor's own infrastructure, exported to
STIX as `indicator --indicates--> intrusion-set`, and stored as actor
edges in the graph — so the graph answered "is APT28 connected to this
IP?" with CONNECTED when the only link was a tool both groups use.

Indicators now carry an attribution level (actor / family / shared_tool).
Shared tooling is excluded from family IOC enrichment by default
(`--include-shared-tooling` to opt in), STIX points family-level evidence
at the malware object rather than the actor, the SIEM CSV gains an
`attribution` column, and connection queries return a verdict that
distinguishes real links from shared infrastructure.

### Fixed — pipeline

- The actor description never reached any reporter, and collector
  indicators arrived with no provenance, so corroboration between sources
  was invisible and confidence was never assigned to them.
- `--output exec` raised `NameError` — a documented flag that never worked.
- STIX output did not validate: string confidences raised, IPv6 and
  `ip:port` values were emitted as `ipv4-addr`, the bundle carried a
  `spec_version` that STIX 2.1 forbids, and THEORY's identity id was not
  a valid UUID.
- `--update-bundles` used `curl` without `--fail`, so an HTTP error wrote
  the error body over the ATT&CK bundle and MITRE silently vanished from
  every dossier. Downloads are now validated and written atomically.
- Scalar fields (origin, first_seen, description) resolved by `--sources`
  order; they now resolve by source authority.
- HIGH confidence required two source ids, which counted ATT&CK and its
  MISP Galaxy import as mutual corroboration. It now requires two
  independent evidence families.
- Sector inference read "banking trojan" as Financial Services, "health
  check" as Healthcare and "watering hole" as Water.

### Fixed — security

- `theory serve` was reachable from any page the user visited: no Host
  pinning (DNS rebinding gave same-origin access to the settings API), no
  token, and no content-type check on mutations. A newline in a setting
  value could append arbitrary `KEY=VALUE` lines to `.env`.
- The path guard was a string-prefix test that accepted sibling
  directories, and one history endpoint had no guard at all.
- HTML reports rendered `javascript:` URLs from vendor feeds as clickable
  links, and were served same-origin with the settings API.
- LLM synthesis ran against a hosted provider whenever a key was present,
  sending actor profiles — including material from the `personal` source
  — off the machine on every run. Now `THEORY_LLM` / `--llm`, defaulting
  to local models only.
- The CISA advisory feed was parsed with the stdlib XML parser, making
  SECURITY.md's hardening claim untrue.

### Fixed — confidence scoring

- **Chronic MEDIUM-confidence bug in cross-source deduplication**
  (`processors/deduplicator.py`). `_HIGH_PROVENANCE_SOURCES` listed the source key
  as `"cisa_advisories"`, but the real CISA collector's `SOURCE_ID` is `"cisa"` —
  `"cisa_advisories"` never appears in any actual pipeline run. Every
  CISA-sourced technique and indicator was silently demoted from MEDIUM to LOW
  confidence on every run since the collector was introduced. The existing test
  fixtures had the identical typo baked in, which is why it went uncaught — fixed
  those too and added two regression tests that lock in both directions.

### Changed — one HTTP client and one cache

`theory/http_client.py` (`HttpClient`) and `theory/disk_cache.py`
(`DiskCache`) replace the `urlopen` + retry loop + `_load_cache`/`_save_cache`
copied into each collector. Seven collectors are migrated (ThreatFox, URLhaus,
MalwareBazaar, AbuseIPDB, GreyNoise, Shodan InternetDB, urlscan.io), with
about 640 lines of duplicated HTTP and cache code removed from them. Requests
are https-only, size-capped and retried with backoff; error messages and logs
carry scheme, host and path only, never a query string or header, so an API
key sent in a URL cannot leak into a debug log. Cache keys are slug plus hash,
writes are atomic, and the cache directory is resolved on use so
`THEORY_HOME` is honoured. Remaining collectors are migrated in later
releases.

### Changed

- Config ships inside the package: a built wheel previously contained no
  `config/*.yaml` at all, so an installed THEORY silently lost alias
  resolution. All paths resolve through `theory/paths.py`.
- One source registry (`theory/sources.py`) replaces eight hand-maintained
  tables; five sources were missing from the web UI's copy.
- The web UI's History page listed only sub-directories and was therefore
  always empty; reporters write flat files.
- LLM egress defaults to local. Set `THEORY_LLM=cloud` to restore the
  previous behaviour.
- **Personal research redirect** (`--init-personal`, `--personal-path`, the
  `personal` source) — a gitignored, two-layer indirection
  (a small redirect file in your OS user-config directory → a private
  indicators file, default `~/.theory/personal_indicators.yaml`, outside the repo
  entirely; an existing in-repo `config/local_sources.yaml` still takes precedence) so you can keep
  your own research alongside every public source without ever risking committing
  it. Even an accidental commit of the redirect file leaks only a path, never
  research content.

### Removed

- CyberMonitor APT campaign collection: a ~200MB clone whose matcher could
  never succeed against that repository's layout.
- The OTX `/adversaries/` endpoint and its slug table: the endpoint does
  not exist, so every run paid for a failing request.
- Unused runtime dependencies (jinja2, click, watchdog, schedule,
  feedparser) and the `internet-scan` extra, which declared SDKs for
  collectors that were never written.
- `config/sources.yaml.example`: a legacy TAXII-era example that nothing read.
- Placeholders for paid sources that were never implemented: the `.env.example`
  "planned sources" entries for `SHODAN_API_KEY`, `CENSYS_API_KEY`,
  `CRIMINALIP_API_KEY` and `VIRUSTOTAL_API_KEY`. The free, keyless
  `shodan_internetdb` source fills the Shodan gap; VirusTotal was skipped in
  favor of urlscan.io, which covers similar ground without a signup.

---

## [1.2.0] — 2026-08-14 to 2026-09-18

Expands actor coverage by two orders of magnitude, adds a structured CVE
pipeline, and ships an optional local web UI.

### Added

- **Actor alias table expanded from ~35 to 1,019 actors (2,455 aliases)**
  (`scripts/import_misp_actors.py`) — a one-time, additive, non-destructive import
  from the MISP Galaxy threat-actor cluster (CC0-licensed, 1,000+ clusters with
  synonyms, country attribution, and MITRE Group ID cross-references). Existing
  hand-curated entries were never overwritten — their alias lists were unioned
  with MISP's synonyms for the same actor, and origin/motivation were filled in
  only where blank. Every other collector that relies on `config/actors.yaml` for
  cross-source name resolution (OTX, Malpedia, CISA advisories, vendor intel)
  benefits immediately, since querying an actor only MISP knew about previously
  meant searching on one name string instead of the full alias set.
- **MISP Galaxy collector** (`misp_galaxy`) — live queries against the same
  threat-actor cluster the import script above uses once, for deep alias lists,
  attribution, and target-sector data on every run. Free, no auth.
- **CISA KEV collector** (`cisa_kev`) — the Known Exploited Vulnerabilities
  catalog as its own source (previously folded into the `cisa` collector), cross-
  referencing CVEs extracted from actor profiles against 1,600+ confirmed-
  exploited CVEs and flagging ransomware associations. Free, no auth.
- **CVE extraction and correlation pipeline** — MITRE ATT&CK technique and
  campaign descriptions are mined for CVE references, which flow through the
  normalizer/deduplicator into a first-class `cves` profile field, then through
  CISA KEV enrichment (`kev_confirmed`, `kev_ransomware`, `kev_vendor`,
  `kev_product`, `kev_date_added`). This is the pipeline `--cve` (v2.0) later
  learned to query directly.
- **`theory serve`** — an optional local web UI (`server/`), built on FastAPI +
  Server-Sent Events, calling the exact same `theory._cli.run()` pipeline as the
  CLI. Binds to `127.0.0.1` by default; nothing leaves your machine except the
  API calls your chosen sources already make. Install with `pip install -e
  ".[serve]"`. See `server/README.md`.
- **NVD collector** (`nvd`) — CVSS scores/vectors, CWE classification, and
  references for CVEs already present in the profile. Free; optional
  `NVD_API_KEY` raises the rate limit from 5 to 50 requests/30s.
- **CIRCL MISP collector** (`circl_misp`) — event-level indicators and campaign
  context from CIRCL's OSINT MISP feed, matched by actor/alias. Free, no auth.
- **Sitemap-based vendor feeds** (`collectors/vendor_intel.py`) — vendor research
  blogs without an RSS feed can now be ingested via `type: sitemap` in
  `config/feeds.yaml`: THEORY fetches the sitemap, filters by `url_pattern`, sorts
  by recency, and follows one level of sitemap indexes. Gzipped sitemaps
  supported. The vendor feed registry grew from ~35 to 50 verified sources.
- **`demo.sh`** — an end-to-end script demonstrating the MISP Galaxy → CVE
  extraction → CISA KEV → ransomware-attribution chain against real actor data.

---

## [1.1.0] — 2026-08-19

Expands intelligence sources from 7 to 13 with six new collectors covering file-based detection, additional IOC types, IP enrichment, and vulnerability correlation.

### Added

- **MalwareBazaar collector** (`malware_bazaar`) — sample hashes (SHA256, MD5, SHA1) with file type, size, and signature metadata, queried by malware family. Requires `ABUSECH_API_KEY`.
- **URLhaus collector** (`urlhaus`) — active and historical malware distribution URLs by family, with online/offline status and payload hash references. Requires `ABUSECH_API_KEY`.
- **GreyNoise collector** (`greynoise`) — IP enrichment that distinguishes targeted activity from internet background noise. Annotates every public IP indicator with noise/RIOT/classification context. Requires `GREYNOISE_API_KEY`.
- **AbuseIPDB collector** (`abuseipdb`) — IP reputation enrichment from community abuse reports. Annotates every public IP indicator with abuse-confidence scores, ISP, country, and usage type. Requires `ABUSEIPDB_API_KEY`.
- **YARA-Rules collector** (`yara`) — file and memory detection rules from the Yara-Rules/rules repository, matched by malware family name. Local clone architecture mirrors SigmaHQ. No auth required.
- **VulDB collector** (`vuldb`) — actor-to-CVE correlation with CVSS scores, exploitability, exploit pricing, and remediation status. Seeds the v2.0 `--cve` correlation layer. Requires `VULDB_API_KEY`.
- **Two new enrichment patterns**: the `collect_for_malware_families()` interface (MalwareBazaar, URLhaus, YARA — pattern shared with existing ThreatFox) and the `enrich_ips()` post-processor interface (GreyNoise, AbuseIPDB).
- **`ABUSECH_API_KEY` shared credential** — one free key from auth.abuse.ch unlocks ThreatFox, MalwareBazaar, and URLhaus. Future-proofs ThreatFox for the pending abuse.ch auth standardization.
- **`--update-bundles` extended** to refresh the YARA-Rules local clone alongside the existing Sigma clone.
- **`cache_ttls` metadata** in `--list-sources` for all six new sources.
- **156 new offline tests** across the six new collectors, bringing the total from 337 to 493+.
- **New source checklist** at `docs/NEW_SOURCE_CHECKLIST.md` — a copy-paste template for every future collector addition covering code, wiring, environment, docs, tests, and verification.

### Changed

- **`.env.example` restructured** into logical sections: LLM providers, core threat intel, abuse.ch ecosystem, IOC enrichment, vulnerability intelligence, v1.2 planned, and optional. Removed unused `MALPEDIA_API_KEY` (Malpedia uses the public API without auth). Moved `NVD_API_KEY` under Vulnerability Intelligence.
- **Source count in intro** updated from 7 to 13, with the new sources listed explicitly in the README.

## [1.0.0] — 2026-08-12

Initial public release.

### Added

- **7 intelligence sources**: MITRE ATT&CK (local STIX bundle), CISA advisories + KEV, Malpedia, AlienVault OTX, SigmaHQ (local clone), ThreatFox, and vendor research blogs (40+ feeds)
- **35 supported threat actors** with 275 aliases and case-insensitive resolution
- **LLM-written intelligence overview** at the top of every dossier, synthesized from all available data (Claude, OpenAI, or Ollama)
- **Vendor intelligence synthesis** via RSS ingestion and LLM relevance scoring
- **Output formats**: terminal dossier, markdown, JSON, STIX 2.1, IOC CSV, HTML, ATT&CK Navigator layer, IR playbook (markdown and Jira wiki markup), and executive summary (BLUF format with optional sector context)
- **Detection coverage gap analysis** against local Sigma rule directories
- **IOC safety**: automatic defanging of all URLs, domains, and IPs in human-readable output
- **Custom feed support** via `config/feeds.yaml`
- **Custom detection repo registry** via `config/detection_repos.yaml`
- **Confidence scoring** with cross-source deduplication
- **ATT&CK Navigator layers** color-coded by confidence level with Sigma coverage boost
- **HTML dossiers** with collapsible sections, sortable TTP tables, tactic filters, IOC freshness indicators, and inline CSS/JS
- **IR playbooks** with IOC blocks, detection checklists, LLM-generated hunt hypotheses, and sector-aware containment guidance
- **Hardened XML parsing** via defusedxml (billion laughs and XXE prevention on RSS feeds)
- **337 fully offline tests** with no API key requirements
- **CI pipeline** with multi-version Python testing (3.11, 3.12), ruff linting, and pip-audit dependency scanning
- **Security audit documentation** and responsible disclosure process

[2.0.0]: https://github.com/threatcraft-co/theory/releases/tag/v2.0.0
[1.2.0]: https://github.com/threatcraft-co/theory/releases/tag/v1.2.0
[1.1.0]: https://github.com/threatcraft-co/theory/releases/tag/v1.1.0
[1.0.0]: https://github.com/threatcraft-co/theory/releases/tag/v1.0.0

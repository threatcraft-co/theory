![Theory Logo](media/Theory%20Logo.png)

[![CI](https://github.com/threatcraft-co/theory/actions/workflows/ci.yml/badge.svg)](https://github.com/threatcraft-co/theory/actions/workflows/ci.yml)

**Multi-source threat actor intelligence for everyone — with memory.**

THEORY is an open-source alternative to enterprise threat intelligence platforms. It generates analyst-grade dossiers on threat actors by aggregating data from 20 free sources, 13 of which need no key at all — MITRE ATT&CK, MISP Galaxy, CIRCL MISP, Malpedia, AlienVault OTX, SigmaHQ, YARA-Rules, ThreatFox, MalwareBazaar, URLhaus, GreyNoise, AbuseIPDB, Shodan InternetDB, urlscan.io, VulDB, NVD, CISA, CISA KEV, and vendor research blogs — then synthesizes everything using an LLM into a clean executive overview and actor-specific intelligence summaries.

As of v2.0, THEORY isn't stateless. Every run feeds a **persistent correlation graph** that accumulates across every query you've ever made, so you can ask "have I ever seen this IP?" or "is this actor connected to this CVE?" without re-running collection, track what's changed for an actor over time, and even watch one continuously.

Built for threat intelligence analysts, detection engineers, security researchers, and students who believe good intelligence shouldn't require a six-figure subscription.

---

## What THEORY produces

For any supported threat actor, THEORY generates:

- **LLM-written synopsis** — 4-6 sentence executive overview synthesized from all available data, at the top of every dossier
- **TTP table** — every known technique with tactic, confidence score, and detection guidance
- **Detection opportunities** — Sigma rules mapped to actor TTPs and YARA rules matched to malware families, plus draft Sigma rule skeletons for every gap
- **Malware inventory** — all associated families with full descriptions, sample hashes (MalwareBazaar), and YARA detection coverage
- **IOC table** — deduplicated, defanged indicators from OTX, ThreatFox, MalwareBazaar, URLhaus, and CIRCL MISP with confidence scores and malware family attribution
- **IP and domain enrichment** — GreyNoise noise/RIOT context, AbuseIPDB reputation scores, Shodan InternetDB open-port/CVE data, and urlscan.io scan history annotate every public IP and domain/URL indicator so analysts can distinguish real infrastructure from internet background radiation
- **Vulnerability intelligence** — CVEs extracted from actor TTPs and cross-referenced against CISA KEV, NVD, and VulDB, with CVSS scores, exploit availability, and remediation status
- **Recent intelligence** — LLM-synthesized summaries of recent vendor research articles, with source attribution and links
- **Campaigns** — full campaign descriptions with dates and ATT&CK links
- **Targeted sectors** and CISA advisories
- **IR playbooks** — analyst-ready checklists with IOC blocks, detection checklists, hunt hypotheses, and containment guidance
- **ATT&CK Navigator layers** — confidence-colored heatmaps importable directly into MITRE Navigator
- **HTML dossiers** — self-contained, shareable intelligence reports that open in any browser
- **Detection coverage gap reports** — compare actor TTPs against your local detection rules

And, persisted across every run rather than per-dossier:

- **A correlation graph** you can query directly — by indicator, technique, CVE, or attack type — with or without re-running collection
- **Change tracking** — what's new or different for an actor since the last time you checked, on demand or continuously
- **Grounded Q&A** — ask a question in plain English and get an answer sourced only from what THEORY has actually recorded

Output formats: terminal dossier, markdown, JSON, STIX 2.1 (for MISP/OpenCTI/Sentinel), IOC CSV, HTML, ATT&CK Navigator, IR playbook (markdown or Jira), and Sigma rule skeletons.

---

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/threatcraft-co/theory
cd theory

# 2. Install the exact, checked package versions, then set up data, settings and API keys
./setup.sh

# 3. Run your first dossier
source .venv/bin/activate
theory --actor APT28
```

`setup.sh` asks before each download and lets you skip every API key; 13 of the 20 sources need none. Run it again whenever something seems to be missing. `./setup.sh --check`, or `theory setup --check`, only reports.

On Windows, or to do it by hand, replace step 2 with:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/app.lock
pip install --no-build-isolation --no-deps -e .
theory setup
```

That's it. Your first dossier renders in the terminal and saves to `output/dossiers/apt28.md` — and the run is now in your local correlation graph at `output/graph/graph.json`, ready to query.

Want a guided tour instead? `./demo.sh` walks through identity resolution, a dossier, attribution levels, every output format, the graph and change tracking, in a throwaway workspace that ignores your API keys.

```bash
# Ask the graph directly, any time after that first run
theory --ioc 1.1.1.1
theory ask "what do we know about APT28's malware?"
```

---

## Sources

20 sources, 13 of which need no API key or signup at all.

<!-- BEGIN GENERATED SOURCE TABLE -->
| Source | What it adds | Auth | Cache |
|---|---|---|---|
| `mitre` | MITRE ATT&CK — techniques, software, campaigns (local bundle, offline) | None | 7 days (enterprise-attack.json) |
| `misp_galaxy` | MISP Galaxy — 1000+ actors, aliases, attribution, target sectors (free, no auth) | None | 7 days |
| `malpedia` | Malpedia malware family database (free, no auth) | None | per request |
| `personal` | Your own local research indicators — never leaves your machine (--init-personal) | None | none — read fresh every run |
| `cisa` | CISA cybersecurity advisories attributed to the actor (free, no auth) | None | per request |
| `circl_misp` | CIRCL OSINT MISP feed — event-level indicators and campaign context (free, no auth) | None | 24h manifest / 7 days per event |
| `otx` | AlienVault OTX pulses and IOCs (free, requires a key) | `OTX_API_KEY` | 24 hours |
| `vendor` | Vendor research blogs, LLM-synthesised (requires an LLM provider) | LLM provider | 7 days per article |
| `cisa_kev` | CISA KEV — flags profile CVEs as confirmed-exploited, adds ransomware use | None | 24 hours |
| `nvd` | NIST NVD — CVSS scores/vectors, CWE classification for profile CVEs | `NVD_API_KEY` (optional) | 30 days per CVE |
| `vuldb` | VulDB actor-CVE correlation and exploit intelligence (free tier) | `VULDB_API_KEY` | 7 days |
| `sigma` | SigmaHQ detection rules mapped to ATT&CK techniques (free, local clone) | `GITHUB_TOKEN` (optional) | 7 days |
| `yara` | YARA rules matched to malware families (free, local clone) | None | 7 days |
| `threatfox` | ThreatFox IOCs by malware family (free, requires an abuse.ch key) | `ABUSECH_API_KEY` | 24 hours |
| `malware_bazaar` | MalwareBazaar sample hashes by malware family (free, requires an abuse.ch key) | `ABUSECH_API_KEY` | 24 hours |
| `urlhaus` | URLhaus malware distribution URLs by family (free, requires an abuse.ch key) | `ABUSECH_API_KEY` | 24 hours |
| `greynoise` | GreyNoise — separates targeted activity from internet background noise | `GREYNOISE_API_KEY` | 7 days |
| `abuseipdb` | AbuseIPDB community IP reputation scores | `ABUSEIPDB_API_KEY` | 3 days |
| `shodan_internetdb` | Shodan InternetDB — open ports, hostnames, CPEs, known CVEs on an IP (free, no auth) | None | 24 hours |
| `urlscan_io` | urlscan.io public scan history for domains/URLs (free, no auth) | `URLSCAN_API_KEY` (optional) | 24 hours |
<!-- END GENERATED SOURCE TABLE -->

`shodan_internetdb` is **not** the paid Shodan search API — it's Shodan's own free, keyless InternetDB lookup service, a deliberately different thing. The paid Shodan and Censys APIs remain unimplemented; the `internet-scan` extra that declared their SDKs was removed in v2.0, since nothing imported them. VirusTotal was considered and skipped in favor of urlscan.io, which covers similar ground without a signup.

```bash
# Live status of all sources
theory --list-sources
```

---

## Usage

### Basic dossier
```bash
theory --actor APT28
theory --actor "Fancy Bear"         # alias resolution — same output
theory --actor "Forest Blizzard"    # same actor, different name
```

### Choosing sources
```bash
# Default (mitre + cisa + cisa_kev + malpedia + misp_galaxy, no auth needed)
theory --actor APT28

# Add community IOCs
theory --actor APT28 --sources mitre,cisa,malpedia,otx

# Full enrichment including detection rules (Sigma + YARA)
theory --actor APT28 --sources mitre,cisa,malpedia,otx,sigma,yara,threatfox

# Complete abuse.ch trifecta (network + file + delivery IOCs)
theory --actor APT28 --sources mitre,malpedia,threatfox,malware_bazaar,urlhaus

# IP + domain enrichment (GreyNoise, AbuseIPDB, Shodan InternetDB, urlscan.io)
theory --actor APT28 --sources mitre,otx,threatfox,greynoise,abuseipdb,shodan_internetdb,urlscan_io

# Vulnerability intelligence (CISA KEV + NVD + VulDB)
theory --actor APT28 --sources mitre,cisa_kev,nvd,vuldb

# Your own research alongside public sources
theory --actor APT28 --sources personal,mitre,cisa

# Everything, with vendor intelligence synthesis (requires LLM key in .env)
theory --actor APT28 --sources mitre,cisa,cisa_kev,malpedia,misp_galaxy,circl_misp,otx,nvd,sigma,yara,threatfox,malware_bazaar,urlhaus,greynoise,abuseipdb,shodan_internetdb,urlscan_io,vuldb,vendor
```

### Output formats
```bash
# Terminal + markdown file (default)
theory --actor APT28

# Raw JSON profile
theory --actor APT28 --output json

# STIX 2.1 bundle (import into MISP, OpenCTI, Sentinel)
theory --actor APT28 --output stix

# IOC-only CSV (for SIEM lookup tables)
theory --actor APT28 --sources mitre,otx,threatfox --output csv

# Self-contained HTML dossier (shareable, opens in any browser)
theory --actor APT28 --sources mitre,malpedia,otx --output html

# ATT&CK Navigator layer (import at mitre-attack.github.io/attack-navigator)
theory --actor APT28 --sources mitre,malpedia,otx --output navigator

# IR playbook with detection checklist and IOC blocks
theory --actor APT28 --sources mitre,sigma --output playbook

# IR playbook in Jira wiki markup
theory --actor APT28 --sources mitre,sigma --output playbook --playbook-format jira

# Non-technical executive summary (BLUF format, requires LLM key)
theory --actor APT28 --output exec

# Executive summary with sector context
theory --actor "Lazarus Group" --output exec --sector finance

# Draft Sigma rule skeletons for every detection gap
theory --actor APT28 --sources mitre,sigma --output sigma-skeleton

# All formats at once
theory --actor APT28 --output all

# Print only — don't write files, don't touch the correlation graph
theory --actor APT28 --no-save --no-graph
```

### Cross-run graph queries

Every `--actor` run feeds a persistent correlation graph at `output/graph/graph.json` — a typed, bidirectional graph of actors, indicators, techniques, malware, CVEs, and campaigns that accumulates across every run you've ever made. You can query it directly, two ways:

```bash
# Standalone — what does THEORY know about this, across every past run?
theory --ioc 1.1.1.1
theory --technique T1566
theory --attack-type ransomware
theory --cve CVE-2023-23397

# Combined with --actor — one question: is THIS actor connected to THIS
# entity, in anything THEORY has ever recorded? (Not two reports stapled
# together — checks for a direct link first, then a shared "bridge" node.)
theory --actor APT28 --ioc 1.1.1.1
theory --actor APT28 --technique T1566
theory --actor APT28 --attack-type espionage
theory --actor APT28 --cve CVE-2023-23397
```

`--attack-type` is deliberately grounded in two fields THEORY already collects reliably — actor motivations and malware type — rather than a separate, hand-built attack-pattern taxonomy. Disable graph writes for a one-off run with `--no-graph`.

### Grounded Q&A — `theory ask`
```bash
theory ask "what do we know about 1.1.1.1?"
theory ask "is APT28 connected to T1566?"
theory ask "what are my own notes on Lazarus Group?"
```

Answers come **only** from what THEORY has actually recorded — the persistent graph and your personal research notes — never from the model's own training data passed off as current intel. Works with any configured LLM provider (Claude, OpenAI, Ollama) via a provider-agnostic tool-calling protocol. Each answer lists the records it rests on; see [How AI statements are checked](#how-ai-statements-are-checked).

### Change tracking — `theory diff` and `--watch`
```bash
# Compare the last two JSON runs for an actor (free — one step of history
# is kept automatically whenever you run --output json or all)
theory --actor APT28 --output json
# ... time passes, new intel appears, you run again ...
theory --actor APT28 --output json
theory diff --actor APT28

# Compare any two profile files directly
theory diff --from old.json --to new.json

# Re-run on a timer and report only what changed (Ctrl+C to stop)
theory --actor APT28 --watch
theory --actor APT28 --watch --watch-interval 900   # every 15 minutes
```

### Your own local research
```bash
# One-time setup — creates a gitignored redirect + starter file
theory --init-personal

# Add your own indicators to ~/.theory/personal_indicators.yaml, then:
theory --actor APT28 --sources personal,mitre,cisa
```

Two-layer, gitignored indirection: a small redirect file (in your OS user-config directory, e.g. `~/.config/theory/local_sources.yaml` on Linux; an existing `config/local_sources.yaml` in the working directory still wins) → a private file outside the repo entirely (default `~/.theory/personal_indicators.yaml`, overridable with `--personal-path`). Even an accidental commit of the redirect leaks only a path, never your research.

### Detection coverage gap analysis
```bash
# Compare actor TTPs against your local detection rules
theory --actor APT28 --sources mitre,sigma --detection-path ~/my-sigma-rules

# Output: coverage %, covered techniques, and gaps sorted by confidence

# Turn every gap into a starting-point Sigma rule (logsource/selection left as TODO)
theory --actor APT28 --sources mitre,sigma --output sigma-skeleton
```

### Browse what's available
```bash
theory --list-actors    # 1,033 supported actors with 2,477 aliases
theory --list-sources   # all 20 sources with auth and cache info
```

### Maintenance
```bash
# Refresh ATT&CK bundle, Sigma rules, YARA rules, MISP Galaxy cluster, and CISA KEV catalog
theory --update-bundles
```

### Verbose / debug mode
```bash
theory --actor APT28 --sources mitre,cisa --verbose
```

### Optional local web UI
```bash
theory serve                     # localhost:8088, opens browser
```

Same pipeline as the CLI, nothing leaves your machine. See `server/README.md`. (The v2.0 graph queries, `theory ask`, `diff`, and `--watch` are CLI-only for now.)

---

## Actor resolution

THEORY knows **1033 actors**, 177 of them pinned to a specific MITRE ATT&CK group id. Any name THEORY recognises for an actor resolves to the same canonical dossier:

```bash
theory --actor "Cozy Bear"          # → APT29
theory --actor "Midnight Blizzard"  # → APT29
theory --actor "NOBELIUM"           # → APT29 (case-insensitive)
theory --actor scatteredspider      # → Scattered Spider (separators optional)
```

The output file is named for the canonical actor — `--actor "Fancy Bear"` produces `apt28.md`.

### Identity names vs. recall aliases

Actor names do two different jobs, and conflating them was the cause of THEORY's worst class of bug before v2.0.

**Identity names** answer *which actor is this?* They are matched exactly, and they are curated so that each one denotes exactly one actor. `--actor` resolves against these.

**Recall aliases** answer *does this document mention the actor?* They are matched with word boundaries, and short or ambiguous names are excluded — `ups` is a real alias of APT3 and `lead` of APT41, but matching them inside "groups" and "leading" attributed unrelated advisories to both.

Some names are **contested**: another catalog assigns them to a different group. MISP Galaxy lists `APT38` and `Moonstone Sleet` as synonyms of Lazarus Group, while MITRE tracks all three separately. Contested names are recorded but never used to resolve an actor, and where MITRE has its own group for one, THEORY does too. You can see the whole picture for any actor in `theory/data/actors.yaml`.

### When THEORY doesn't know an actor

Unknown input is an error with suggestions, not a guess:

```bash
$ theory --actor "Lazarus Grop"
[theory] Unknown actor: 'Lazarus Grop'
[theory] Did you mean: Lazarus Group?
```

For an actor too new to be in any catalog, `--allow-unknown` searches free-text sources for the literal name and labels the dossier as unresolved.

```bash
theory --list-actors    # every known actor and its aliases
```

---

## Indicator attribution

Not every indicator in a dossier is tied to the actor equally well, and THEORY says which is which rather than presenting them all as the actor's own infrastructure.

| Level | Meaning | Example |
|---|---|---|
| `actor` | A source explicitly attributes this to the actor | An IP named in a CISA advisory about them |
| `family` | Tied to a malware family the actor uses | A ThreatFox IOC for X-Agent |
| `shared_tool` | Tied to software many unrelated actors use | A Cobalt Strike C2 |

This matters most on export. STIX asserts `indicator --indicates--> intrusion-set` only for `actor`-level evidence; family-level evidence points at the malware object instead, because that is what the source actually established. The IOC CSV carries an `attribution` column so commodity infrastructure can be filtered out before anything reaches a blocklist.

By default, IOC enrichment skips widely-shared tooling entirely — querying ThreatFox for "Cobalt Strike" returns infrastructure belonging to hundreds of unrelated operators. Use `--include-shared-tooling` to collect it anyway; it will be tagged `shared_tool` everywhere it appears.

The same distinction drives cross-run connection queries:

```bash
$ theory --actor APT28 --ioc 198.51.100.9
NOT CONNECTED — only shared tooling links these.
Shared:      Cobalt Strike (used by 2 actors)
Widely-used tooling is not attribution evidence.
```

---

## Where your data goes

THEORY is local-first: dossiers, the correlation graph, your personal notes and every cache stay on your machine. Two things can send data out, and you control both.

**1. Source lookups.** Each source you enable is queried over HTTPS. Collectors that look an actor or malware family up (Malpedia, OTX, ThreatFox and so on) send that name; ATT&CK, Sigma and YARA run from local copies after `--update-bundles`. The enrichment sources send the **indicator itself** to a third party: public IPs to GreyNoise, AbuseIPDB and Shodan InternetDB, and domains/URLs to urlscan.io. If an indicator is sensitive (for instance one from your own incident), leave those sources out with `--sources`. Private and reserved addresses are never sent. Each API key is sent only to the service it belongs to.

**2. LLM synthesis.** This is the one part that can send the *whole actor profile* off your machine. It is opt-in by provider class:

```bash
theory --actor APT28 --llm off      # no synthesis at all
theory --actor APT28 --llm local    # on-machine models only (Ollama) — the default
theory --actor APT28 --llm cloud    # allow Claude / OpenAI
```

Set `THEORY_LLM` in `.env` to make a choice permanent. The default is `local`: simply having `ANTHROPIC_API_KEY` in your environment is not taken as consent to send actor profiles — including anything derived from `--sources personal` — to a third party on every run. When a cloud key is configured but the policy declines it, THEORY says so and names the flag.

---

### Letting a team sign in

`theory serve` starts with no accounts: the link it prints gives whoever opens it full access. Add an account and everyone has to sign in instead:

```bash
theory users add ada --role admin      # the first account must be an admin
theory users add bob --role analyst
theory users                           # who can sign in
```

| Role | Can |
|---|---|
| Viewer | Read dossiers |
| Analyst | Also create dossiers |
| Admin | Also manage API keys, settings and people, and see the activity log |

Passwords need 15 characters or more. People are signed out after 8 hours without use, and once a day regardless. Disabling someone or changing their role takes effect at once. If an admin forgets their password, run `theory users password NAME` on the machine THEORY runs on.

Accounts, sessions and the activity log are in `output/theory.db`. THEORY still answers only on the machine it runs on. Opening it to a network needs HTTPS, which is planned.

### Where API keys are kept

`theory keys set NAME` saves a key in the macOS Keychain, the Windows Credential Manager, or the desktop keyring on Linux. The web UI's Settings page saves keys there too.

```bash
theory keys                    # where each key is kept (never shows the key)
theory keys set OTX_API_KEY    # asks for the key, so it stays out of your shell history
theory keys import             # moves keys from an existing .env into the keychain
theory keys delete OTX_API_KEY
```

An environment variable is used first, then the keychain, then `.env`. Where there is no keychain, such as a server, keep using `.env` or environment variables. Set `THEORY_KEYCHAIN=off` to ignore the keychain.

This keeps keys out of backups, synced folders and commits. It does not stop a malicious program that is already running under your account.

---

## LLM Actor Synopsis

Every dossier opens with an **Intelligence Overview** — a 4-6 sentence executive synopsis written by Claude (or your configured LLM) using the full aggregated profile as context.

The synopsis:
- Uses the name you queried, not aliases
- Covers origin, motivations, target sectors, signature TTPs, notable malware, and recent activity
- Works with or without `--sources vendor` — synthesizes from structured MITRE data alone if needed
- Appears at the top of both the terminal output and the markdown file

### How AI statements are checked

The model must give the exact source words behind every statement. THEORY then looks for those words itself, and removes a statement when:
- the quote is not in the source
- it contains a number, date, CVE, technique, address or name that the evidence does not
- it drops a "not" or a "suspected" that the source has
- the quote is about another known actor, or about something else

Reports show the quotes, and how many statements were removed. If nothing passes, no AI text is shown. Advice, such as hunt ideas and containment steps, has no source to quote. It is labelled as AI-written, and lines naming an indicator, CVE or technique that THEORY did not supply are removed.

This compares words, not meaning. A statement can still misread a real quote, so read the quote before you rely on it. It also cannot tell whether the source itself is right.

**LLM provider resolution order:** Claude → OpenAI → Ollama. Set `THEORY_LLM_PROVIDER` in `.env` to override, or leave blank to auto-detect. Ollama runs fully offline. The same provider resolution backs `theory ask` and the LLM-generated playbook/exec-summary content.

---

## Vendor Intelligence Synthesis

When you add `vendor` to your sources, THEORY fetches recent articles from 50 threat research blogs (Mandiant, Google TAG, Unit 42, Secureworks, Recorded Future, CrowdStrike, Kaspersky GReAT, Check Point Research, Sophos, Proofpoint, and more) and uses an LLM to synthesize what each article reveals about your actor specifically. Sites without an RSS feed can be ingested via a sitemap-based feed type instead — see "Adding custom feeds" below.

```bash
# Choose a provider in .env, and save its key in the keychain
echo "THEORY_LLM_PROVIDER=claude" >> .env
theory keys set ANTHROPIC_API_KEY

# Run with synthesis
theory --actor "Lazarus Group" --sources mitre,malpedia,otx,vendor
```

The dossier includes a **Recent Intelligence** section with actor-specific summaries, source attribution, and direct links to original articles.

---

## Sigma Detection Rules

THEORY uses a local clone of the SigmaHQ repository — no rate limits, no API, instant results.

```bash
# First run clones the repo (~150MB, ~1-2 minutes, one time only)
theory --actor APT28 --sources mitre,sigma --no-save

# Every subsequent run is instant
theory --actor APT28 --sources mitre,sigma --no-save
```

Detection rules are linked directly to actor TTPs in the dossier. Techniques with no matching rule show up in the detection-coverage gap analysis below, and can be turned into draft rule skeletons with `--output sigma-skeleton`. See `docs/SIGMA_RATE_LIMITS.md` for full architecture details.

---

## YARA Rules

Where Sigma covers log-based and network detection, YARA covers file-based and memory detection. THEORY uses a local clone of the Yara-Rules/rules repository — no rate limits, no API, instant results.

```bash
# First run clones the repo (~50MB, ~1 minute, one time only)
theory --actor APT28 --sources mitre,malpedia,yara --no-save

# Every subsequent run is instant
theory --actor APT28 --sources mitre,malpedia,yara --no-save
```

YARA rules are matched to malware family names in the actor profile (from MITRE, Malpedia, and MISP Galaxy) and attached to the corresponding malware entries in the dossier. Sigma and YARA together give complete detection coverage: network AND endpoint.

---

## IP and Domain Enrichment

Every public IP indicator can be annotated with up to three independent reputation/context signals, and every domain/URL indicator with one more:

- **GreyNoise** distinguishes targeted activity from internet background noise. An IP flagged as RIOT (known benign service like a CDN or DNS resolver) or as scanning noise is almost certainly a false positive.
- **AbuseIPDB** provides a community abuse-confidence score (0-100) reflecting how many independent reporters have flagged the IP as abusive.
- **Shodan InternetDB** reports what the infrastructure actually looks like right now — open ports, hostnames, CPEs, and any CVEs Shodan has flagged against the IP. Free and keyless; a different question than the two above ("what does this look like" vs. "is this malicious").
- **urlscan.io** reports whether anyone has publicly scanned a domain or URL already, what it resolved to, and whether it was flagged malicious. Free and keyless; only ever reads existing public scans.

```bash
# Enrich IPs with all three IP sources, plus domain/URL scan history
theory --actor APT28 --sources mitre,otx,threatfox,greynoise,abuseipdb,shodan_internetdb,urlscan_io
```

Free tier limits are conservative — GreyNoise Community is 50 lookups/week and AbuseIPDB is 1,000 checks/day, so THEORY caps enrichment per run (25 for GreyNoise, 50 for AbuseIPDB, 40 for Shodan InternetDB and urlscan.io) and caches aggressively (7 days for GreyNoise, 3 for AbuseIPDB, 24 hours for the two newer keyless sources since open ports and scan history change faster than IP reputation).

Only real answers are cached. "This IP isn't in the database" is remembered for the cache period; a timeout, a rate limit (HTTP 429), a server error or a rejected key is **not**, so a bad minute never turns into days of silently missing context. If a source rate-limits you, THEORY stops querying it for the rest of that run (still using anything already cached), and three failures in a row stop it too. Either way you get one warning saying how many lookups were skipped and that the next run will retry them.

---

## abuse.ch Trifecta (ThreatFox + MalwareBazaar + URLhaus)

One free API key from [auth.abuse.ch](https://auth.abuse.ch/) unlocks three complementary IOC sources that together cover every stage of a malware infrastructure lifecycle:

- **ThreatFox** — command and control IOCs (IPs, domains, URLs) by malware family
- **MalwareBazaar** — sample hashes (SHA256, MD5, SHA1) with file metadata and signatures
- **URLhaus** — active and historical payload distribution URLs

```bash
# Complete abuse.ch coverage — network C2, file hashes, delivery URLs
theory --actor APT28 --sources mitre,malpedia,threatfox,malware_bazaar,urlhaus
```

---

## Vulnerability Intelligence

CVEs mentioned in MITRE ATT&CK technique and campaign descriptions are extracted automatically and cross-referenced against three sources:

- **CISA KEV** — flags confirmed-exploited CVEs and ransomware associations (1,600+ entries). Free, no auth.
- **NVD** — CVSS scores and vectors, CWE classification, and reference links for CVEs already in the profile. Free; an optional `NVD_API_KEY` raises the rate limit from 5 to 50 requests/30s.
- **VulDB** — actor-to-CVE correlation with exploitability and exploit-pricing data. Requires `VULDB_API_KEY` (free tier: 50 credits/day).

```bash
theory --actor APT28 --sources mitre,cisa_kev,nvd,vuldb
```

Once a CVE is in the graph, you can query it directly — see "Cross-run graph queries" above.

---

## HTML Dossier

THEORY generates self-contained HTML dossiers with a dark intelligence-grade aesthetic. No server required — opens in any browser, works offline. All CSS and JS are embedded inline.

```bash
theory --actor APT28 --sources mitre,malpedia,otx --output html
# writes: output/dossiers/apt28.html
```

Features: collapsible sections, sortable TTP table, tactic filter buttons, IOC freshness indicators (fresh/aging/stale), malware cards, vendor intel cards, and a confidence summary header. Shareable as a single file.

---

## ATT&CK Navigator Export

THEORY exports ATT&CK Navigator v4.5 layers, color-coded by confidence level (HIGH=red, MEDIUM=amber, LOW=yellow). Techniques with Sigma coverage get a score boost.

```bash
theory --actor APT28 --sources mitre,malpedia,otx --output navigator
# writes: output/dossiers/apt28.navigator.json
```

Import into Navigator:
1. Go to https://mitre-attack.github.io/attack-navigator/
2. Open Layer → Upload from Local
3. Select the `.navigator.json` file

---

## IR Playbook

THEORY generates incident response playbooks from actor profiles — structured, analyst-ready checklists that turn intelligence into action.

```bash
# Markdown format (renders in GitHub, Confluence, Notion, ServiceNow)
theory --actor APT28 --sources mitre,sigma --output playbook

# Jira wiki markup (paste directly into issue descriptions)
theory --actor APT28 --sources mitre,sigma --output playbook --playbook-format jira
```

Playbook sections:
- **Immediate IOC Blocks** — FRESH and AGING indicators formatted for firewall/SIEM
- **Detection Checklist** — TTPs as checkboxes with Sigma rule links, grouped by tactic
- **Hunt Hypotheses** — LLM-generated plain-language hunt queries per high-confidence TTP
- **Malware Reference** — known families, types, and hashes
- **Containment Guidance** — LLM-generated, sector-aware response steps (use `--sector` to tailor)
- **References** — all source URLs cited in the profile

---

## Detection Coverage Gap Analysis

Compare an actor's TTPs against your local detection rules to find where you lack coverage.

```bash
theory --actor APT28 --sources mitre,sigma --detection-path ~/my-sigma-rules
```

THEORY greps your detection directory for each technique ID and reports:
- Percentage of techniques tagged in a rule, with a visual bar
- **Gaps** — techniques with no local rule, sorted by confidence (HIGH first)
- **Tagged in a rule** — techniques a local rule claims to detect

A tag is only a claim. To find out whether the rules work, test them (below).

### Do the rules fire?

```bash
theory --update-bundles
theory coverage --actor APT28 --rules ~/my-sigma-rules
theory test-rules ~/my-sigma-rules
```

Both commands run your Sigma rules against the recorded attack logs SigmaHQ publishes beside its rules. Nothing leaves your machine. `coverage` sorts an actor's techniques into three groups:

- **Proven** — a rule fired on a recorded attack using that technique
- **Unproven** — a rule exists, but nothing here shows that it fires
- **No rule**

Where a public SigmaHQ rule is proven for a technique you are missing, it is suggested. Without `--rules`, `coverage` measures SigmaHQ's public rules instead of yours.

To keep a proven rule, save it to your own rules repository:

```bash
theory save-rule --actor APT28 --technique T1003.003 --repo ~/my-detections
```

This makes one commit on a new branch, holding the rule and a page of evidence: why it matters, which recorded events it fired on, and what the test does not show. Your files and current branch stay as they are, and nothing is pushed. Use `--rule FILE` to save a rule of your own. A rule that is not proven for the technique is refused.

Limits: "proven" means the rule caught at least one real example. Techniques come from SigmaHQ's tags, and one recording can carry several, so read the matched event before relying on it. It says nothing about false positives, or whether your SIEM collects those logs. Only Windows recordings exist today, so rules for cloud, Linux, macOS and network logs are reported as `unsupported`. Add `--json` for scripts, or `--strict` on `test-rules` to fail a CI job.

### Reports and starter rules

The tag comparison saves a markdown report to `output/dossiers/<actor>_coverage_gap.md`. Turn every gap directly into a starting-point Sigma rule:

```bash
theory --actor APT28 --sources mitre,sigma --output sigma-skeleton
# writes: output/dossiers/<actor>_sigma_skeletons.yml
```

Skeletons are deliberately boilerplate-only — title, rule ID, status, ATT&CK tags, and references are filled in, but `logsource` and `detection.selection` are left as explicit `TODO` markers for you to fill in from your own environment. THEORY has no way to know your log sources, and a plausible-looking fabricated rule is worse than a blank one.

---

## IOC Safety

All URLs, domains, and IPs in THEORY dossiers are automatically defanged using industry-standard notation — `hxxp://`, `[.]` — so they cannot be accidentally clicked or resolved in any markdown renderer, browser, or IDE preview.

The IOC CSV export (`--output csv`) retains raw values for SIEM ingestion, where your platform handles the defanging.

---

## Adding custom feeds

Add your own RSS feeds to `theory/data/feeds.yaml` (or a `config/feeds.yaml` in your working directory, which overrides it):

```yaml
custom:
  - name: My Internal TI Feed
    url: https://internal.company.com/threat-intel
    rss: https://internal.company.com/threat-intel/rss
    type: rss
    tier: 2
    apt_focus: true
    tags: [internal, custom]
    enabled: true
```

Sites without an RSS feed can be ingested via a sitemap instead:

```yaml
custom:
  - name: Vendor Without RSS
    url: https://vendor.com/blog/
    sitemap: https://vendor.com/sitemap.xml
    type: sitemap
    url_pattern: "/blog/"       # filters the sitemap to relevant URLs
    tier: 2
    tags: [vendor]
    enabled: true
```

THEORY fetches the sitemap, filters by `url_pattern`, sorts by recency, and follows one level of sitemap indexes (gzipped sitemaps supported).

---

## STIX 2.1 Export

THEORY produces valid STIX 2.1 bundles importable into:

- **MISP** — import via `Events → Import → STIX 2.x`
- **OpenCTI** — import via the STIX connector
- **Splunk Enterprise Security** — via the TAXII connector
- **Microsoft Sentinel** — via the Threat Intelligence data connector

```bash
theory --actor APT28 --sources mitre,malpedia,otx --output stix
# writes: output/dossiers/apt28.stix.json
```

---

## Architecture

```
theory/                              ← Python package (CLI entry point)
  __init__.py                        ← public API: main(), run()
  __main__.py                        ← enables python -m theory
  _cli.py                            ← pipeline orchestrator and CLI
  _version.py                        ← version string
  actors.py                          ← actor identity vs recall resolution (exact match, never substring)
  attribution.py                     ← three attribution levels: actor / family / shared_tool
  sources.py                         ← the one source registry (CLI, web UI and README table derive from it)
  paths.py                           ← every filesystem location (config, cache, output, graph)
  schema.py                          ← profile schema
  http_client.py                     ← shared HTTPS client: retries, size cap, typed errors, no secrets in logs
  disk_cache.py                      ← shared TTL cache: caches real answers, never failures
  _net.py                            ← validated, atomic downloads for --update-bundles
  bundles.py                         ← which data files are downloaded, and from where
  setup_cli.py                       ← `theory setup`: finds what is missing and offers to fix it
  data/                              ← packaged config: actors.yaml, feeds.yaml,
                                       detection_repos.yaml, shared_tooling.yaml
                                       (a ./config/ or $THEORY_CONFIG_DIR copy of any file overrides it)

collectors/
  base.py                            ← base collector class
  mitre_attack.py                    ← MITRE ATT&CK (local STIX bundle)
  cisa_advisories.py                 ← CISA advisories
  cisa_kev.py                        ← CISA KEV catalog cross-referencing
  misp_galaxy.py                     ← MISP Galaxy threat-actor cluster
  circl_misp.py                      ← CIRCL OSINT MISP feed
  malpedia.py                        ← Malpedia malware database
  alienvault_otx.py                  ← AlienVault OTX pulses and IOCs
  nvd.py                             ← NIST NVD CVE enrichment
  sigma_rules.py                     ← SigmaHQ local clone (no rate limits)
  yara_rules.py                      ← YARA-Rules local clone (file/memory detection)
  threatfox.py                       ← ThreatFox IOC database (network C2)
  malware_bazaar.py                  ← MalwareBazaar sample hashes (file IOCs)
  urlhaus.py                         ← URLhaus malware distribution URLs
  _abusech.py                        ← shared abuse.ch reply handling (query_status allowlist)
  greynoise.py                       ← GreyNoise IP noise/RIOT enrichment
  abuseipdb.py                       ← AbuseIPDB IP reputation enrichment
  shodan_internetdb.py               ← Shodan InternetDB IP enrichment (free, keyless)
  urlscan_io.py                      ← urlscan.io domain/URL scan-history enrichment
  _enrich.py                         ← shared per-indicator enrichment loop (cache, pacing, stop on 429)
  _ip.py                             ← is_public_ip(): which IPs may be sent to third parties
  vuldb.py                           ← VulDB actor-CVE correlation
  vendor_intel.py                    ← RSS/sitemap feed fetcher + relevance scorer
  intelligence_synthesizer.py        ← LLM provider abstraction + synthesis
  intelligence_agent.py              ← provider-agnostic tool-calling loop (`theory ask`)
  personal_intel.py                  ← gitignored personal research redirect

processors/
  normalizer.py                      ← Schema validation and normalization
  deduplicator.py                    ← Cross-source dedup + confidence scoring
  correlator.py                      ← cross-referenced views: kill chain, coverage, priority actions
  graph.py                           ← persistent correlation graph + multi-axis queries
  diff.py                            ← change-tracking engine (`theory diff` / `--watch`)
  sigma_skeleton.py                  ← draft Sigma rule generation for detection gaps

mappers/
  mitre.py                           ← MITRE ATT&CK mapper
  cisa.py                            ← CISA mapper

reporters/
  dossier.py                         ← Rich terminal + markdown output
  json_reporter.py                   ← JSON profile export (rotates .previous.json for diffing)
  stix_reporter.py                   ← STIX 2.1 bundle export
  csv_reporter.py                    ← IOC-only CSV export
  html_reporter.py                   ← Self-contained HTML dossier
  navigator_reporter.py              ← ATT&CK Navigator layer export
  playbook_reporter.py               ← IR playbook (markdown + Jira)

server/                              ← optional local web UI (`theory serve`, FastAPI + SSE; experimental)

scripts/
  build_actor_identities.py          ← regenerates theory/data/actors.yaml (identity/recall split)
  import_misp_actors.py              ← additive MISP Galaxy actor-table expansion

docs/
  SIGMA_RATE_LIMITS.md               ← Sigma architecture docs
  SCHEDULED_UPDATES.md               ← Cron/launchd automation setup
  SECURITY_AUDIT_2026-06.md          ← Security audit documentation
  NEW_SOURCE_CHECKLIST.md            ← checklist for adding a new collector

tests/                               ← offline test suite (hermetic: no network, no real keys, no real user dirs)
```

The two ideas to know before changing anything: **identity vs recall** (`--actor` resolves by exact match against `identity_names`; looser `recall_aliases` only decide whether a document mentions an actor) and **failures are never cached** (only a definitive "the source has nothing" is). Both are enforced by tests.

---

## Running the tests

```bash
pytest tests/ -v                              # all tests
pytest tests/test_graph.py -v                 # persistent correlation graph only
pytest tests/test_stix_reporter.py -v         # STIX only
pytest tests/test_security_hardening.py -v    # security hardening
```

All tests run fully offline and need no API keys. `tests/conftest.py` is hermetic: it clears every THEORY and API-key environment variable, disables `.env` loading, points `THEORY_HOME` at a temp directory and runs each test in a temp working directory, so a key in your own shell or `.env` cannot change what a test exercises and a test run cannot touch your real caches or graph. The suite needs the development packages (`pip install --require-hashes -r requirements/dev.lock`), and lint is just `ruff check .`.

Run it on Python 3.11 as well as your newest interpreter: 3.11 is the supported floor and rejects syntax newer versions accept.

---

## Requirements

- Python 3.11+
- Dependencies installed from `requirements/app.lock`, which covers the web UI and rule testing too. pip refuses any package that does not match its recorded hash. To choose your own versions instead, use `pip install -e ".[serve,detect]"`
- ATT&CK bundle, downloaded by `./setup.sh` or `theory --update-bundles`
- API keys: see `.env.example` for the full list with registration links — only `OTX_API_KEY` is needed for the default-plus-community experience; 13 of the 20 sources need no key at all

---

## Contributing

See `CONTRIBUTING.md` for the full guide. Quick reference:

**Adding a new actor** — edit `theory/data/actors.yaml` and add a new entry. Names that `--actor` should resolve go in `identity_names`; see [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-new-actor-easiest-contribution) for the schema and rules.

**Adding a new source** — implement collector, mapper, and tests. See `CONTRIBUTING.md` and `docs/NEW_SOURCE_CHECKLIST.md`.

**Adding a vendor feed** — edit `theory/data/feeds.yaml` and add to the `sources` list (RSS or sitemap).

**Reporting issues** — `github.com/threatcraft-co/theory/issues`

---

## Legal

THEORY aggregates publicly available third-party data. See `DISCLAIMER.md` and `LEGAL.md` for full terms.

---

## License

MIT License — see `LICENSE` for details.

---

*Built by [Threatcraft](https://github.com/threatcraft-co) — open-source threat intelligence for the security community.*

![Theory Logo](media/Theory%20Logo.png)

[![CI](https://github.com/threatcraft-co/theory/actions/workflows/ci.yml/badge.svg)](https://github.com/threatcraft-co/theory/actions/workflows/ci.yml)

**Open source threat intelligence: dossiers on threat actors, a memory of every run, and tests that show which detection rules work.**

THEORY collects what public sources say about a threat actor and merges it into one dossier that shows what each source contributed. It can draw on 20 sources: MITRE ATT&CK, MISP Galaxy, Malpedia, CISA advisories, CISA KEV, NVD, CIRCL MISP, AlienVault OTX, SigmaHQ, YARA-Rules, ThreatFox, MalwareBazaar, URLhaus, GreyNoise, AbuseIPDB, Shodan InternetDB, urlscan.io, vendor research blogs, your own notes, and VulDB, which is [switched off for now](#current-limits).

It runs on your own machine, from the command line or a local web page, and it does four things:

- **Dossiers.** Techniques, malware, indicators, vulnerabilities and campaigns for an actor, in formats your other tools can read.
- **Memory.** Every run feeds a correlation graph on your disk. Ask "have I ever seen this IP?" or "is this actor connected to this CVE?" without collecting again.
- **Detection testing.** Run Sigma rules against recorded attacks to see which ones fire, and save the ones that do to your own repository.
- **Optional AI.** A local model, or Claude or OpenAI if you allow it, writes summaries. A statement is shown only when THEORY finds its quote in the source.

Built for threat intelligence analysts, detection engineers, security researchers, and students who believe good intelligence shouldn't require a six-figure subscription.

> This page describes the `main` branch. It is ahead of the last release, v2.0.0: see [Unreleased](CHANGELOG.md#unreleased) for what is new.

---

## What THEORY produces

For each actor, depending on the sources you choose:

- **Source results** — what every source did: used, no data, failed or skipped, with the reason
- **Techniques** — ATT&CK technique, tactic, confidence, and a public rule or ATT&CK's own detection advice
- **Detection opportunities** — SigmaHQ rules matched to techniques, and YARA rules matched to malware families
- **Malware and tools** — families with descriptions, and sample hashes from MalwareBazaar
- **Indicators** — deduplicated and defanged, from OTX, ThreatFox, MalwareBazaar, URLhaus and CIRCL MISP, each with a confidence and an [attribution level](#indicator-attribution)
- **IP and domain context** — GreyNoise, AbuseIPDB, Shodan InternetDB and urlscan.io
- **Vulnerabilities** — CVEs a source links to this actor, marked if they are in CISA KEV, with CVSS scores from NVD
- **Campaigns, targeted sectors and CISA advisories**
- **With AI on** — an overview at the top, and summaries of recent vendor articles

Output formats: terminal, markdown, JSON, STIX 2.1, IOC CSV, HTML, ATT&CK Navigator layer, incident response playbook (markdown or Jira), executive summary, and draft Sigma rules.

Across runs:

- **A correlation graph** you can query by indicator, technique, CVE or attack type
- **Change tracking** — what is different for an actor since last time, on demand or on a timer
- **Questions in plain English**, answered only from what THEORY has recorded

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

`setup.sh` asks before each download (about 130 MB in total) and lets you skip every API key; 13 of the 20 sources need none. Run it again after an update, or whenever something seems to be missing. `./setup.sh --check`, or `theory setup --check`, only reports.

On Windows, or to do it by hand, replace step 2 with:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/app.lock
pip install --no-build-isolation --no-deps -e .
theory setup
```

Your first dossier is shown in the terminal and saved to `output/dossiers/apt28.md`. The run is also in your correlation graph, `output/graph/graph.json`, ready to query. To work in the browser instead, run `theory serve`.

Want a guided tour instead? `./demo.sh` walks through identity resolution, a dossier, attribution levels, every output format, the graph and change tracking, in a throwaway workspace. It uses only sources that need no key.

```bash
# Ask the graph directly, any time after that first run
theory --ioc 1.1.1.1
theory ask "what do we know about APT28's malware?"
```

---

## Sources

13 of the 20 sources need no API key. Two of those need something else from you: `vendor` needs an AI provider, and `personal` reads your own notes.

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
| `vuldb` | VulDB actor-CVE correlation (not connected yet) | `VULDB_API_KEY` | 7 days |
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

`shodan_internetdb` is Shodan's free InternetDB lookup, not the paid Shodan search API. THEORY has no support for the paid Shodan API, Censys or VirusTotal.

```bash
# Every source, with the key it needs and how long answers are cached
theory --list-sources
```

### Current limits

- **VulDB is skipped.** Its general search does not show that an actor used a vulnerability, so it stays out of dossiers until THEORY uses VulDB's threat actor data.
- **Not every source has been confirmed against the live service** since the latest changes. The automated tests use recorded and simulated replies. OTX, the abuse.ch sources, Malpedia, CISA advisories and the vendor feeds are the main ones still to confirm. The **Source Results** table in each dossier shows what worked in your run. If a source fails, please [open an issue](https://github.com/threatcraft-co/theory/issues).
- **A setup check only shows that a key is present**, not that the service accepts it.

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
# Default (mitre + misp_galaxy + malpedia + cisa + cisa_kev, no key needed)
theory --actor APT28

# Add community IOCs
theory --actor APT28 --sources mitre,cisa,malpedia,otx

# Full enrichment including detection rules (Sigma + YARA)
theory --actor APT28 --sources mitre,cisa,malpedia,otx,sigma,yara,threatfox

# Complete abuse.ch trifecta (network + file + delivery IOCs)
theory --actor APT28 --sources mitre,malpedia,threatfox,malware_bazaar,urlhaus

# IP + domain enrichment (GreyNoise, AbuseIPDB, Shodan InternetDB, urlscan.io)
theory --actor APT28 --sources mitre,otx,threatfox,greynoise,abuseipdb,shodan_internetdb,urlscan_io

# Vulnerability intelligence (CISA KEV + NVD)
theory --actor APT28 --sources mitre,cisa_kev,nvd

# Your own research alongside public sources
theory --actor APT28 --sources personal,mitre,cisa

# Everything, with vendor article summaries (needs an AI provider, see below)
theory --actor APT28 --sources mitre,cisa,cisa_kev,malpedia,misp_galaxy,circl_misp,otx,nvd,sigma,yara,threatfox,malware_bazaar,urlhaus,greynoise,abuseipdb,shodan_internetdb,urlscan_io,vendor
```

### Output formats
```bash
# Terminal + markdown file (default)
theory --actor APT28

# Raw JSON profile
theory --actor APT28 --output json

# STIX 2.1 bundle (for MISP, OpenCTI and others, see "STIX 2.1 Export")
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

# Non-technical executive summary (BLUF format, needs an AI provider)
theory --actor APT28 --output exec

# Executive summary with sector context
theory --actor "Lazarus Group" --output exec --sector finance

# Draft Sigma rules for techniques with no public rule
theory --actor APT28 --sources mitre,sigma --output sigma-skeleton

# Dossier, JSON, STIX, CSV, Navigator and HTML at once
# (not the playbook, executive summary or draft rules)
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

Answers come **only** from what THEORY has actually recorded — the persistent graph and your personal research notes — never from the model's own training data passed off as current intel. Works with Ollama, Claude or OpenAI, under the same [AI policy](#where-your-data-goes) as everything else. Your notes are looked up by the actor they are tagged with. Each answer lists the records it rests on; see [How AI statements are checked](#how-ai-statements-are-checked).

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

# Output: share of techniques tagged in a rule, and the gaps sorted by confidence

# Test whether rules fire on recorded attacks
theory coverage --actor APT28 --rules ~/my-sigma-rules
```

See [Detection coverage](#detection-coverage) for what each one tells you.

### Browse what's available
```bash
theory --list-actors    # 1,033 supported actors with 2,477 aliases
theory --list-sources   # all 20 sources with auth and cache info
```

### Maintenance
```bash
# Refresh ATT&CK bundle, Sigma rules, YARA rules, MISP Galaxy cluster, and CISA KEV catalog
theory --update-bundles

# Find out what is missing or out of date, and fix it
theory setup

# Show the installed version
theory --version
```

`--update-bundles` refreshes the Sigma and YARA rules only once they have been downloaded. To run it on a schedule, see [docs/SCHEDULED_UPDATES.md](docs/SCHEDULED_UPDATES.md).

### Verbose / debug mode
```bash
theory --actor APT28 --sources mitre,cisa --verbose
```

### Web page
```bash
theory serve                     # localhost:8088, opens your browser
```

Create dossiers, open past ones, and manage API keys and people. It runs the same collection as the command line and listens only on this machine. The graph queries, `theory ask`, `theory diff`, `--watch` and the rule testing commands are command line only for now. See [server/README.md](server/README.md).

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

Dossiers, the correlation graph, your personal notes, accounts and every cache stay on the machine THEORY runs on. There is no telemetry. Two things can send data out, and you control both.

**1. Source lookups.** Each source you enable is queried over HTTPS. Collectors that look an actor or malware family up (Malpedia, OTX, ThreatFox and so on) send that name; ATT&CK, Sigma and YARA run from local copies after `--update-bundles`. The enrichment sources send the **indicator itself** to a third party: public IPs to GreyNoise, AbuseIPDB and Shodan InternetDB, and domains/URLs to urlscan.io. If an indicator is sensitive (for instance one from your own incident), leave those sources out with `--sources`. Private and reserved addresses are never sent. Each API key is sent only to the service it belongs to.

**2. AI.** This is the one part that can send the *whole actor profile* off your machine. It is opt-in by provider class:

```bash
theory --actor APT28 --llm off      # no synthesis at all
theory --actor APT28 --llm local    # on-machine models only (Ollama) — the default
theory --actor APT28 --llm cloud    # allow Claude / OpenAI
```

`local` refuses an Ollama server on another machine. Set `THEORY_LLM` in `.env` to make a choice permanent; `theory ask` follows it too. The default is `local`: simply having `ANTHROPIC_API_KEY` in your environment is not taken as consent to send actor profiles — including anything derived from `--sources personal` — to a third party on every run. When a cloud key is configured but the policy declines it, THEORY says so and names the flag.

Every outbound request goes through one guard, `theory/safe_http.py`. It allows only HTTPS, refuses private and cloud-metadata addresses, and drops API keys when a redirect leaves the original site. A local Ollama server is the exception.

---

## Accounts and API keys

### Letting a team sign in

`theory serve` starts with no accounts: the link it prints gives whoever opens it full access. Add an account and everyone has to sign in instead:

```bash
theory users add ada --role admin      # the first account must be an admin
theory users add bob --role analyst
theory users                           # who can sign in
theory users role bob admin            # change what someone may do
theory users disable bob               # and `enable`
```

| Role | Can |
|---|---|
| Viewer | Read dossiers |
| Analyst | Also create dossiers |
| Admin | Also manage API keys, settings and people, and see the activity log |

Everyone can change their own password. Passwords need 15 characters or more. People are signed out after 8 hours without use, and once a day regardless. Disabling someone or changing their role takes effect at once. If an admin forgets their password, run `theory users password NAME` on the machine THEORY runs on.

Accounts, sessions and the activity log are in `output/theory.db`. THEORY still listens only on the machine it runs on. To reach it from elsewhere, put a tunnel with its own access check in front of it: see [A public address](server/README.md#a-public-address). Serving HTTPS itself, single sign-on and GitHub sign-in are planned, not built.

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

## AI summaries

AI is optional. Without it you still get the full dossier, minus the written overview and article summaries.

```bash
# Free, and nothing leaves your machine: install Ollama from https://ollama.com, then
ollama pull llama3.2

# Or a hosted provider, with your own paid key. Profiles are sent to it.
echo "THEORY_LLM=cloud" >> .env
theory keys set ANTHROPIC_API_KEY       # or OPENAI_API_KEY
```

THEORY tries Claude, then OpenAI, then Ollama, and uses the first one the policy allows and that is available. Set `THEORY_LLM_PROVIDER` to `claude`, `openai` or `ollama` to choose.

With AI on, a dossier opens with an **Intelligence Overview**: a short summary of origin, motives, targets, techniques, malware and recent activity, written from the collected profile. It works with or without `--sources vendor`. The same provider writes article summaries, `--output exec`, the advice in playbooks, and `theory ask` answers.

### How AI statements are checked

The model must give the exact source words behind every statement. THEORY then looks for those words itself, and removes a statement when:
- the quote is not in the source
- it contains a number, date, CVE, technique, address or name that the evidence does not
- it drops a "not" or a "suspected" that the source has
- the quote is about another known actor, or about something else

Reports show the quotes, and how many statements were removed. If nothing passes, no AI text is shown. Advice, such as hunt ideas and containment steps, has no source to quote. It is labelled as AI-written, and lines naming an indicator, CVE or technique that THEORY did not supply are removed.

This compares words, not meaning. A statement can still misread a real quote, so read the quote before you rely on it. It also cannot tell whether the source itself is right.

---

## Vendor articles

With `vendor` in your sources, THEORY reads recent posts from a list of 50 security research blogs, such as Google Threat Intelligence (Mandiant), Unit 42, Microsoft, CrowdStrike, Kaspersky, Check Point Research and Proofpoint. It picks the ones that mention your actor, and uses AI to summarise what each says about them.

```bash
theory --actor "Lazarus Group" --sources mitre,malpedia,otx,vendor --llm cloud
```

Leave out `--llm cloud` to use a local model. The dossier gets a **Recent Intelligence** section with a summary, the source and a link for each article. Blogs change address and block readers from time to time, so some may return nothing.

---

## Sigma and YARA rules

THEORY keeps local copies of [SigmaHQ](https://github.com/SigmaHQ/sigma) (log-based detection, about 65 MB) and [Yara-Rules](https://github.com/Yara-Rules/rules) (file and memory detection, about 10 MB). Searching them needs no network and has no rate limit. `./setup.sh` offers to download them; otherwise the first run that needs them does. Both need git.

```bash
theory --actor APT28 --sources mitre,malpedia,sigma,yara
```

Sigma rules are matched to techniques by their ATT&CK tag, up to 10 for each technique. YARA rules are matched to malware by family name. A match means a rule exists, not that it works: see [Do the rules fire?](#do-the-rules-fire) More detail is in [docs/SIGMA_RATE_LIMITS.md](docs/SIGMA_RATE_LIMITS.md).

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

THEORY lists a CVE only when a source links it to the actor: ATT&CK's text about what that actor did, or a CISA advisory about them. CVEs that ATT&CK names as general examples of a technique are left out. Two sources add detail:

- **CISA KEV** — flags confirmed-exploited CVEs and ransomware associations (more than 1,800 entries). Free, no auth.
- **NVD** — CVSS scores and vectors, CWE classification, and reference links for CVEs already in the profile. Free; an optional `NVD_API_KEY` raises the rate limit from 5 to 50 requests/30s.

```bash
theory --actor APT28 --sources mitre,cisa_kev,nvd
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

Opened through `theory serve`, a report is shown without scripts, because it contains text from third parties. Sorting and filtering work when you open the file itself.

---

## ATT&CK Navigator Export

THEORY exports ATT&CK Navigator v4.5 layers, color-coded by confidence level (HIGH=red, MEDIUM=amber, LOW=yellow). The comment on each technique names a matching public Sigma rule, if there is one.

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
- **Hunt Hypotheses** — AI-written hunt ideas for the highest-confidence techniques
- **Malware Reference** — known families and tools, with a short description
- **Containment Guidance** — AI-written response steps (use `--sector` to tailor them)
- **References** — all source URLs cited in the profile

The two AI-written sections appear only when AI is on, and are labelled as suggestions. Check them before you act.

---

## Detection coverage

Compare an actor's TTPs against your local detection rules to find where you lack coverage.

```bash
theory --actor APT28 --sources mitre,sigma --detection-path ~/my-sigma-rules
```

THEORY searches your rule files for each technique ID and reports:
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

With SigmaHQ's public rules in December 2026, APT28 has 93 techniques: 37 proven, 30 with an unproven rule and 26 with none.

To keep a proven rule, save it to your own rules repository:

```bash
theory save-rule --actor APT28 --technique T1003.003 --repo ~/my-detections
```

This makes one commit on a new branch, holding the rule and a page of evidence: why it matters, which recorded events it fired on, and what the test does not show. Your files and current branch stay as they are, and nothing is pushed. Use `--rule FILE` to save a rule of your own. A rule that is not proven for the technique is refused.

Limits: "proven" means the rule caught at least one real example. Techniques come from SigmaHQ's tags, and one recording can carry several, so read the matched event before relying on it. It says nothing about false positives, or whether your SIEM collects those logs. Only Windows recordings exist today, so rules for cloud, Linux, macOS and network logs are reported as `unsupported`. Add `--json` for scripts, or `--strict` on `test-rules` to fail a CI job.

### Reports and starter rules

The tag comparison saves a markdown report to `output/dossiers/<actor>_coverage_gap.md`. To get a draft rule for every technique that has no public SigmaHQ rule:

```bash
theory --actor APT28 --sources mitre,sigma --output sigma-skeleton
# writes: output/dossiers/<actor>_sigma_skeletons.yml
```

The drafts are based on SigmaHQ's rules, not on the folder you give `--detection-path`. Keep `sigma` in the sources, or every technique counts as a gap. They are deliberately boilerplate-only — title, rule ID, status, ATT&CK tags, and references are filled in, but `logsource` and `detection.selection` are left as explicit `TODO` markers for you to fill in from your own environment. THEORY has no way to know your log sources, and a plausible-looking fabricated rule is worse than a blank one.

---

## IOC Safety

URLs, domains and IPs in the terminal, markdown, HTML and playbook outputs are defanged using industry-standard notation — `hxxp://`, `[.]` — so they cannot be accidentally clicked or resolved in any markdown renderer, browser, or IDE preview.

The CSV, JSON and STIX files keep the real values, because other tools need them. Handle those files with care.

---

## Adding custom feeds

Add your own RSS feeds to `theory/data/feeds.yaml`, or to a copy at `config/feeds.yaml` in your working directory. The copy replaces the built-in list, so start from the whole file:

```yaml
custom:
  - name: My Threat Intel Feed
    url: https://intel.example.com/blog
    rss: https://intel.example.com/blog/rss
    type: rss
    tier: 2
    apt_focus: true
    tags: [custom]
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

Feeds must use HTTPS and a public address. THEORY refuses to connect to addresses inside a private network.

---

## STIX 2.1 Export

THEORY writes a STIX 2.1 bundle to a file, for you to import:

- **MISP** and **OpenCTI** import STIX 2.1 files
- **Splunk Enterprise Security** accepts [uploaded STIX files](https://help.splunk.com/en/splunk-enterprise-security-7/administer/7.3/threat-intelligence/upload-a-stix-or-openioc-structured-threat-intelligence-file-in-splunk-enterprise-security)
- **Microsoft Sentinel** [imports a plain list of STIX objects](https://learn.microsoft.com/en-us/azure/sentinel/indicators-bulk-file-import), not a bundle, and only some object types. Take the list out of the bundle's `objects` field

The tests check bundles with the reference `stix2` library. Imports into these products have not been tested yet. THEORY does not push data to them or run a TAXII server. A Splunk connection is planned.

```bash
theory --actor APT28 --sources mitre,malpedia,otx --output stix
# writes: output/dossiers/apt28.stix.json
```

---

## Architecture

```
setup.sh                   ← installs the locked packages, then runs `theory setup`
demo.sh                    ← guided tour in a throwaway workspace

theory/                    ← the Python package
  _cli.py                  ← command line, and the pipeline that builds a dossier
  sources.py               ← the one source registry (command line, web page and README table use it)
  source_status.py         ← what each source did in a run
  actors.py                ← which actor a name means (exact match, never substring)
  attribution.py           ← three attribution levels: actor / family / shared_tool
  claims.py                ← checks every AI statement against its source
  safe_http.py             ← the only way out to the network, and its rules
  http_client.py           ← HTTPS client: retries, size cap, no secrets in logs
  disk_cache.py            ← caches real answers, never failures
  keys.py, keys_cli.py     ← API keys: environment, system keychain, .env
  accounts.py, users_cli.py ← people, roles, sessions and the activity log (SQLite)
  setup_cli.py             ← `theory setup`: finds what is missing and offers to fix it
  bundles.py, _net.py      ← which data files are downloaded, checked and swapped in
  detection_cli.py         ← `theory coverage`, `test-rules` and `save-rule`
  detection/               ← runs Sigma rules on recorded attacks, saves proven rules
  paths.py                 ← every file location
  schema.py                ← profile schema
  data/                    ← actors.yaml, feeds.yaml, detection_repos.yaml, shared_tooling.yaml
                             (a copy in ./config/ or $THEORY_CONFIG_DIR overrides each file)

collectors/                ← one file for each source, plus:
  _abusech.py, _enrich.py, _ip.py  ← shared helpers: abuse.ch replies, lookups, IP filtering
  intelligence_synthesizer.py      ← AI providers, the off / local / cloud policy, summaries
  intelligence_agent.py            ← the lookup loop behind `theory ask`
  personal_intel.py                ← your own notes

mappers/                   ← turn ATT&CK and CISA data into the common schema

processors/
  normalizer.py            ← validates and normalises records
  deduplicator.py          ← merges sources and scores confidence
  correlator.py            ← kill chain, rule coverage, priority actions
  graph.py                 ← correlation graph and its queries
  diff.py                  ← change tracking (`theory diff`, `--watch`)
  sigma_skeleton.py        ← draft Sigma rules

reporters/                 ← terminal and markdown, JSON, STIX, CSV, HTML, Navigator, playbook
  common.py, evidence.py   ← shared wording, and how AI quotes are shown

server/                    ← the web page (`theory serve`, FastAPI): see server/README.md

requirements/              ← lock files: exact versions with hashes
scripts/
  update-locks.sh          ← rebuilds the lock files
  build_actor_identities.py, import_misp_actors.py  ← rebuild the actor table

docs/                      ← scheduled updates, Sigma details, source checklist, 2026 audit
tests/                     ← offline test suite (no network, no real keys, no real user folders)
```

**Confidence.** HIGH means two or more independent kinds of source agree. MEDIUM means one of MITRE ATT&CK or CISA says so alone. LOW is everything else. ATT&CK and MISP Galaxy count as one, because Galaxy builds on ATT&CK. Most techniques are therefore MEDIUM.

The two ideas to know before changing anything: **identity vs recall** (`--actor` resolves by exact match against `identity_names`; looser `recall_aliases` only decide whether a document mentions an actor) and **failures are never cached** (only a definitive "the source has nothing" is). Both are enforced by tests.

---

## Running the tests

```bash
pytest tests/ -v                              # all tests
pytest tests/test_graph.py -v                 # persistent correlation graph only
pytest tests/test_stix_reporter.py -v         # STIX only
pytest tests/test_security_hardening.py -v    # security hardening
```

All tests run fully offline and need no API keys. `tests/conftest.py` is hermetic: it clears every THEORY and API-key environment variable, disables `.env` loading, points `THEORY_HOME` at a temp directory and runs each test in a temp working directory, so your own keys cannot change what a test exercises and a test run cannot touch your real caches or graph. The suite needs the development packages (`pip install --require-hashes -r requirements/dev.lock`), and lint is just `ruff check .`.

Run it on Python 3.11 as well as your newest interpreter: 3.11 is the supported floor and rejects syntax newer versions accept.

---

## Requirements

- Python 3.11 or newer. The tests run on 3.11 to 3.14
- git, for the Sigma and YARA rules
- macOS, Linux or Windows. `setup.sh` is for macOS and Linux; the automated tests run on Linux
- Dependencies installed from `requirements/app.lock`, which covers the web UI and rule testing too. pip refuses any package that does not match its recorded hash. To choose your own versions instead, use `pip install -e ".[serve,detect]"`
- ATT&CK bundle, downloaded by `./setup.sh` or `theory --update-bundles`
- API keys: none needed to start. `theory setup` lists each one, what it adds and where to get it. `OTX_API_KEY` and `ABUSECH_API_KEY`, both free, add the most indicators

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide. Quick reference:

**Adding a new actor** — edit `theory/data/actors.yaml` and add a new entry. Names that `--actor` should resolve go in `identity_names`; see [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-new-actor-easiest-contribution) for the schema and rules.

**Adding a new source** — implement collector, mapper, and tests. See `CONTRIBUTING.md` and `docs/NEW_SOURCE_CHECKLIST.md`.

**Adding a vendor feed** — edit `theory/data/feeds.yaml` and add to the `sources` list (RSS or sitemap).

**Reporting issues** — [open an issue](https://github.com/threatcraft-co/theory/issues). Report security problems privately instead: see [SECURITY.md](SECURITY.md).

---

## Legal

THEORY aggregates publicly available third-party data. See [DISCLAIMER.md](DISCLAIMER.md) and [LEGAL.md](LEGAL.md) for full terms, and [CREDITS.md](CREDITS.md) for the data, libraries and AI assistance behind it.

---

## License

MIT License — see `LICENSE` for details.

---

*Built by [Threatcraft](https://github.com/threatcraft-co) — open-source threat intelligence for the security community.*

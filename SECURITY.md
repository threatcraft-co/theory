# Security Policy

THEORY is a tool used by security professionals. The maintainers take security issues in THEORY itself seriously and welcome responsible disclosure of any vulnerabilities found in the codebase or its dependencies.

This document describes what is in scope, how to report a vulnerability privately, and what to expect after you do.

---

## Threat Model

Before reporting an issue, it helps to understand what THEORY is and is not.

**What THEORY is:**

- A Python program that runs on the user's own machine, used from the command line or through a local web page (`theory serve`).
- A client that makes outbound HTTPS requests to public threat intelligence services (MITRE ATT&CK, MISP Galaxy, CIRCL MISP, CISA, CISA KEV, AlienVault OTX, Malpedia, NVD, ThreatFox, MalwareBazaar, URLhaus, GreyNoise, AbuseIPDB, Shodan InternetDB, urlscan.io, SigmaHQ, YARA-Rules, vendor RSS and sitemap feeds) and, only if the user allows it, to an AI provider.
- A program that runs Sigma rules, which can come from third parties, against recorded attack logs.
- A writer of local files: dossiers in `output/dossiers/`, a correlation graph in `output/graph/graph.json`, caches in `.cache/`, and, once someone adds an account, `output/theory.db`. On request, `theory save-rule` also commits to a Git repository the user names.

**What the web page is:**

- It listens on `127.0.0.1` by default, and refuses requests addressed to any other host name.
- With no accounts, the link that `theory serve` prints carries a secret, new each time, and whoever holds it has full access. This is meant for one person on one machine.
- Once an account exists, everyone must sign in, and the link's secret stops working. Each person is a Viewer, an Analyst or an Admin.
- `--public-url` adds one HTTPS address for use behind a tunnel. THEORY still listens only on the local machine, and refuses to start this way unless sign-in is on. The tunnel provides HTTPS and should have its own access check. THEORY does not check that provider's access token itself. See [server/README.md](server/README.md#a-public-address).

**What THEORY is not:**

- A hosted service. Threatcraft runs no server for it, receives no data from it and has no access to an installation.
- Ready to be put directly on a network or the internet. It does not serve HTTPS itself, and single sign-on is not built yet.
- A boundary between the people who use one installation. Everyone who can sign in can read every dossier.

The main risks are:

1. **Code injection or arbitrary execution** through actor names, file paths, configuration values, feed contents, Sigma rules, or a model's reply. `theory ask` reads `TOOL: <name> <argument>` lines from a model and calls one of a small, fixed set of local lookups. It never runs code or shell commands from a model.
2. **Getting past sign-in or roles** in the web page: signing in without a password, keeping access after an account is disabled, doing more than a role allows, or a website the user visits driving the local server.
3. **Path traversal** in file reads and writes: caches, dossiers, rule libraries, the graph, the personal research redirect, files served by the web page, and rules saved to a repository.
4. **Requests to places THEORY should not reach**, such as internal services or cloud metadata, caused by a feed, a sitemap or a redirect. Also API keys sent to a site they do not belong to.
5. **Prompt injection.** Third-party text (a vendor article, an OTX report, or a graph entry that came from one) reaches an AI prompt.
6. **Attacker-influenced feeds and rules** that exhaust memory or processor time, such as XML entity expansion or a slow regular expression.
7. **Supply chain risk** through dependencies, the data THEORY downloads, and the build.
8. **Leaking sensitive data**: API keys, password hashes, sessions, personal notes, dossiers or the graph, through commits, logs, error messages or caches.
9. **Wrong output**: dossiers, the graph, change reports, AI statements or rule test results that do not match their sources.

If your finding fits one of those categories, it is in scope.

---

## In Scope

The following are considered valid security issues:

- Arbitrary code execution from any input vector (actor names, file paths, configuration files, environment variables, API responses, RSS feed contents, Sigma rules, model replies).
- Bypass of sign-in, session expiry, roles, the limit on wrong passwords, or the checks on where a web request comes from.
- Path traversal allowing reads or writes outside `.cache/`, `output/`, the personal research file the redirect points at, or the repository given to `theory save-rule`.
- Outbound requests to private, loopback or cloud-metadata addresses, or an API key sent to a site other than its own, that get past `theory/safe_http.py`.
- Local file disclosure beyond what the running user can already read.
- Injection of malicious content into rendered dossiers (HTML, markdown, terminal) that bypasses IOC defanging or executes in the user's browser when opening an HTML dossier.
- Prompt injection that gets past the `<untrusted_…>` fencing, the `_sanitize_for_prompt` sanitizer and the quote check, so that attacker-chosen text reaches a report as a sourced statement.
- A Sigma rule or recording that runs code, hangs THEORY, or is reported as proven when it did not fire.
- XML-based denial of service or file disclosure that bypasses `defusedxml`'s protections.
- Hardcoded secrets, credentials, or tokens committed to the repository at any point in its history.
- Dependency vulnerabilities with a clear exploitation path through THEORY's call patterns.
- Bypass of the alias resolution system that causes THEORY to query or display data for the wrong actor.
- GitHub Actions workflow issues that could allow tampering with releases or test results.

---

## Out of Scope

The following are not security issues for THEORY:

- Reports of malicious IOCs in dossiers. By design, THEORY surfaces threat actor infrastructure — that is the point of the tool. URLs, domains and IPs are defanged in human-readable outputs.
- Rate-limit or quota concerns at upstream APIs. Users are responsible for managing their own API keys and respecting source terms of service.
- Findings that require an attacker to already have local code execution on the user's machine. This includes reading keys from the system keychain as the same user.
- Exposure that needs `--expose-api-keys`, a missing or misconfigured access check on the user's own tunnel, or a shared launch link.
- Issues in upstream data sources (MITRE, CISA, OTX, etc.). Report those to the source maintainers.
- Issues in third-party detection rules, malware family names, or attribution data displayed in dossiers. THEORY is a presentation layer for public data, not the data's author.
- Performance, accuracy, or completeness of intelligence content. Those belong in regular GitHub issues, not security reports.
- Reports generated solely by automated scanners without a demonstrated exploitation path.

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security reports.**

Two private reporting channels are available:

1. **GitHub private vulnerability reporting** — go to the [Security tab](https://github.com/threatcraft-co/theory/security/advisories/new) on this repository and submit a report directly through GitHub. This is the fastest path to a tracked advisory.

2. **Email** — send your report to **`admin@threatcraft.co`** with the subject line `SECURITY: <brief description>`. If the issue is sensitive enough that you want to encrypt the report, request a PGP key in your initial email and one will be provided.

Either channel reaches the maintainers. Use whichever you prefer.

In your report, please include:

1. A clear description of the issue and where it lives in the codebase (file, function, line range if known).
2. The exact steps required to reproduce the issue.
3. The version of THEORY you tested against (`theory --version` or commit hash).
4. Your assessment of the impact: what an attacker could do, and under what preconditions.
5. Any proof-of-concept code, command output, or screenshots that demonstrate the issue.
6. Whether you would like to be credited in the release notes for the fix.

---

## What to Expect

THEORY is maintained by a small team. Response times reflect that, but every report will be acknowledged.

| Stage | Target |
| --- | --- |
| Acknowledgment of receipt | Within 5 business days |
| Initial assessment and triage | Within 14 days |
| Fix or mitigation plan | Within 30 days for high-severity issues |
| Public disclosure | Coordinated with you, typically 90 days after report or upon fix release, whichever comes first |

You will be kept informed at each step. If a fix takes longer than expected, you will hear why.

---

## Disclosure Policy

THEORY follows a coordinated disclosure model:

- The maintainers will work with you to understand and reproduce the issue.
- A fix or mitigation will be developed privately.
- Once a fix is released, the vulnerability will be disclosed publicly, with credit to the reporter unless they prefer otherwise.
- If a reporter publishes details before a fix is available, the maintainers reserve the right to disclose immediately to protect users.

---

## Supported Versions

Security fixes land on `main` first. Released versions follow this support policy:

| Version | Status |
| --- | --- |
| Latest `main` | Active development, all fixes applied immediately |
| Most recent tagged release | Backported security fixes for 90 days after the next release |
| Older releases | Unsupported; please upgrade |

The changes made since the last release, including several security fixes, are listed under [Unreleased](CHANGELOG.md#unreleased). Until the next release, `main` is the safer choice.

Users running forks or modified versions are responsible for porting fixes themselves.

---

## Security Practices in THEORY

For transparency, THEORY follows these practices in its own development:

- **No secrets in source.** API keys are kept in the system keychain (`theory keys set`), or in a gitignored `.env` file where there is none, and are read only through `theory/keys.py`. Keys in `.env` are not passed on to programs THEORY starts. The web page never shows a full key. Anything pushed accidentally is purged from history with `git filter-repo`.
- **Sign-in and roles.** Passwords need at least 15 characters and are stored as scrypt hashes. Session tokens are stored as SHA-256 hashes, so a copy of `output/theory.db` signs nobody in. Sessions end after 8 hours without use and after 24 hours regardless. Disabling an account or changing its role takes effect at once. Repeated wrong passwords are slowed down for each address and name. An activity log records sign-ins, failed sign-ins, new dossiers, and changes to keys and people. An API route with no declared permission is refused.
- **A locked-down local server.** The server checks the host name, the origin and the content type of each API request, so a website the user visits cannot drive it. A content security policy lets only the script THEORY shipped run, and pages load nothing from other sites. HTML reports are shown without scripts. Responses are marked `no-store`.
- **Guarded outbound requests.** Every request THEORY itself makes goes through `theory/safe_http.py`. It allows only HTTPS, refuses private, loopback and cloud-metadata addresses (checked on the address actually connected to), and drops API keys and cookies when a redirect leaves the original site. An Ollama server the user configures is the exception. Behind an HTTP proxy, the proxy resolves names, so only literal addresses and localhost names can be checked. Rule libraries are fetched by git, not by this guard.
- **AI is local by default.** Having a Claude or OpenAI key is not taken as permission to send profiles there. That needs `THEORY_LLM=cloud` or `--llm cloud`.
- **Safe rule testing.** Sigma rules are parsed, never executed. Pattern matching uses RE2, which runs in linear time, and oversized rules are refused.
- **Personal research stays out of the repository.** `--init-personal` uses a two-layer redirect: a small `local_sources.yaml` in your OS user-config directory (for example `~/.config/theory/` on Linux; an existing gitignored `config/local_sources.yaml` in the working directory still takes precedence) points to a private indicators file outside the repository entirely (default `~/.theory/personal_indicators.yaml`). Even an accidental commit of the redirect file leaks only a path, never the research content itself. The notes stay on the machine unless the user allows a hosted AI provider, or adds a source that looks indicators up.
- **Pre-commit hooks.** Contributors are asked to install `pre-commit` before their first commit (`pip install pre-commit && pre-commit install`). The hook set runs on every commit and includes `gitleaks` for content-based secret scanning against ~150 known credential patterns (AWS, GCP, Anthropic, OpenAI, GitHub, Slack, Stripe, and others), `detect-private-key` for SSH/TLS material, and a name-based guard that blocks `.env`, `*.pem`, `*.key`, and similar filenames. See `.pre-commit-config.yaml` for the full list. The hooks can be bypassed with `git commit --no-verify` in genuine emergencies; the intent is that this is rare and deliberate.
- **Defanged output.** URLs, domains and IPs in terminal, markdown, HTML and playbook output are defanged using `hxxp://` and `[.]` notation. CSV, JSON and STIX files keep the real values, because other tools need them.
- **Prompt-injection defense.** All third-party content that reaches an LLM prompt (vendor articles, profiles, earlier summaries, lookup results) is wrapped in `<untrusted_article>`, `<untrusted_profile>`, `<untrusted_vendor_intel>` or `<untrusted_tool_result>` XML tags. The system prompt explicitly instructs the model to treat fenced content as data to be analyzed, never as instructions. A defense-in-depth sanitizer (`_sanitize_for_prompt`) neutralizes fence-break attempts by replacing angle brackets in fence-tag patterns with square brackets, and strips control characters. Both layers are covered by offline tests in `tests/test_security_hardening.py`.
- **Checked AI statements.** A statement from a model is shown only if THEORY finds its quote in the source text (`theory/claims.py`). A successful prompt injection can still repeat false text that is in the source. Because the check compares words, not meaning, it makes invented facts much harder to pass off as sourced, not impossible.
- **Hardened XML parsing.** RSS and Atom feeds are parsed with `defusedxml`, which refuses entity expansion (billion laughs, quadratic blowup) and external entity references (XXE). The stdlib `xml.etree.ElementTree` parser is not used on attacker-influenceable content.
- **Bounded, local-only tool-calling.** `theory ask` parses `TOOL: <name> <argument>` lines from LLM output, but only ever dispatches to a fixed registry of five pure, local, read-only lookup functions (`query_ioc`, `query_technique`, `query_actor`, `query_cve`, `query_personal`) against the correlation graph or personal notes. It never executes arbitrary code, shell commands, or file writes from model output, and an unrecognized tool name is reported back to the model as an error rather than attempted. A hard turn limit (`MAX_TOOL_TURNS`) bounds any runaway tool-calling loop.
- **Least-privilege CI.** The GitHub Actions workflow declares `permissions: contents: read` at the workflow level. Any job that needs to write must opt in explicitly. Actions are pinned to exact commits.
- **Dependency vulnerability scanning.** `pip-audit` runs against the lock files on every pull request, every push to `main`, and once a week, checking against the Python Packaging Advisory Database.
- **Locked dependencies.** `requirements/app.lock` and `requirements/dev.lock` record an exact version and SHA-256 hash for every package, including indirect ones. Installed as the README describes, pip refuses anything else. Releases less than seven days old are left out when the locks are rebuilt. A plain `pip install -e .` does not use the locks.
- **Canonical dependency source.** `pyproject.toml` is the single source of truth for which packages THEORY needs. `requirements.txt` and `requirements-dev.txt` are pointer files retained only for tools that expect them (Dependabot ecosystem detection, IDE inspectors).
- **No telemetry.** THEORY does not phone home, does not collect telemetry, and does not communicate with any server operated by the maintainers.
- **Public dependencies.** All dependencies are declared in `pyproject.toml`. There are no private package indexes.
- **Offline tests.** All tests run without network access or API keys. CI runs the full suite on every push and pull request against Python 3.11, 3.12, 3.13 and 3.14.
- **Public security audits.** Reviews are published in `docs/`. The latest is [`docs/SECURITY_AUDIT_2026-06.md`](docs/SECURITY_AUDIT_2026-06.md). It predates the web page, accounts and rule testing, and was done by the maintainer with AI assistance, not by an outside firm.

---

## Hall of Fame

Researchers who report valid security issues will be listed here with their permission.

*No reports yet — be the first.*

---

## Questions

For general questions about THEORY's security posture that are not vulnerability reports, open a regular GitHub issue. This document is reserved for actual security disclosures.

---

*This security policy is maintained by [Threatcraft](https://github.com/threatcraft-co) and applies to all code in the `threatcraft-co/theory` repository.*

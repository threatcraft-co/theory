# THEORY — Disclaimer and Limitation of Liability

**Threatcraft Holdings LLC dba Threatcraft**
Last updated: December 2026
Governing entity jurisdiction: State of Delaware, United States

---

## 1. Nature of the Tool

THEORY is an open-source threat actor intelligence aggregation framework. It
collects, normalizes, and synthesizes publicly available information from
third-party sources including but not limited to MITRE ATT&CK, MISP Galaxy,
CIRCL MISP, Malpedia, AlienVault OTX, SigmaHQ, YARA-Rules, ThreatFox,
MalwareBazaar, URLhaus, GreyNoise, AbuseIPDB, Shodan InternetDB, urlscan.io,
NIST NVD, CISA, CISA KEV, and vendor research blogs.

As of v2.0, THEORY also maintains a **local persistent correlation graph**
(`output/graph/graph.json`) that accumulates entities (indicators, techniques,
malware, CVEs, campaigns) across every run on the user's own machine, and can
answer natural-language questions about that locally-recorded data via an
optional LLM tool-calling feature (`theory ask`). Both are entirely local:
the graph is a file on the user's disk, and `theory ask` only ever queries
that local file and the user's own optional personal-research notes — it does
not send the graph's contents anywhere except to the user's own configured
LLM provider, when that feature is used, subject to Section 8 below.

THEORY can also run detection rules against publicly available recordings of
attacks (`theory test-rules`, `theory coverage`) and copy a rule into a
repository the user names (`theory save-rule`). A rule reported as "proven"
fired on at least one recording. That is not a statement that it will detect
an attack in any particular environment, or that it causes no false alarms.

THEORY also includes an optional web page (`theory serve`) that the user runs
on their own machine. If the user adds accounts, their names, password hashes,
sessions and an activity log are stored in a local file. Threatcraft does not
host this page and has no access to it.

THEORY does not produce original threat intelligence research. All data
surfaced by THEORY originates from external sources that Threatcraft does
not own, control, maintain, or independently verify. Threatcraft makes no
claim of ownership over any data ingested, processed, or displayed by this
tool, including data accumulated in a user's own local correlation graph.

---

## 2. Intended Use

THEORY is designed for use by:

- Threat intelligence analysts and researchers
- Detection engineers and security operations professionals
- Penetration testers and red team operators engaged in **authorized**
  security assessments (see Section 3)
- Students and academics studying cybersecurity
- Organizations conducting defensive security operations

This tool is intended to support the security community's collective
understanding of threat actors, their tactics, techniques, and procedures
(TTPs), and associated indicators of compromise (IOCs).

---

## 3. Penetration Testing and Offensive Security Research

The use of THEORY in the context of penetration testing, red team operations,
and offensive security research occupies a nuanced legal and ethical space
that this agreement does not explicitly govern in its entirety.

Threatcraft **does not oppose** the use of THEORY by security
professionals engaged in:

- Authorized penetration testing under a signed rules of engagement agreement
- Red team operations conducted with explicit written authorization from
  the asset owner
- Vulnerability research conducted within the bounds of applicable bug bounty
  programs or responsible disclosure frameworks
- Academic or laboratory research in controlled environments

Threatcraft **does not explicitly endorse or warrant** the suitability
of THEORY outputs for any specific offensive security engagement, and users
operating in this context assume full responsibility for ensuring their
activities comply with all applicable laws, regulations, and contractual
obligations in their jurisdiction.

**If you are uncertain whether your intended use is authorized or lawful,
do not proceed. Seek qualified legal counsel before using threat intelligence
data in any offensive security context.**

---

## 4. Prohibited Uses

The following uses of THEORY and any data obtained through it are explicitly
prohibited:

- **Unauthorized computer access**: Using THEORY outputs to facilitate
  unauthorized access to computer systems, networks, or data in violation
  of the Computer Fraud and Abuse Act (18 U.S.C. § 1030), the UK Computer
  Misuse Act 1990, or equivalent laws in any jurisdiction

- **Targeting individuals or organizations without authorization**: Using
  threat actor profiles, IOCs, or TTPs to conduct surveillance, harassment,
  stalking, or any operation against individuals or organizations without
  explicit legal authorization

- **Malicious attribution**: Deliberately misusing threat attribution data
  to falsely implicate innocent parties, organizations, or nations in
  cyber operations

- **Weaponization**: Using THEORY outputs to develop, enhance, or deploy
  offensive cyber capabilities against targets without authorization

- **Data harvesting for commercial surveillance**: Using THEORY to build
  profiles of individuals or organizations for commercial surveillance,
  data brokerage, or any purpose unrelated to legitimate security research

- **State-sponsored offensive operations**: Use by or on behalf of any
  government or state actor in conducting offensive cyber operations against
  civilian infrastructure, democratic institutions, or in violation of
  international law

- **Any use that is unlawful** under the laws of the user's jurisdiction,
  the jurisdiction in which the target operates, or United States federal law

Violation of these prohibitions constitutes a material breach of this
agreement and may expose the user to civil and criminal liability independent
of any action by Threatcraft

---

## 5. No Warranty

THEORY is provided **"as is"** and **"as available"** without warranty of
any kind, express or implied, to the fullest extent permitted by applicable
law. Threatcraft expressly disclaims all warranties including but not
limited to:

- Accuracy, completeness, currency, or timeliness of any information
  produced by the tool
- Fitness for a particular purpose, including but not limited to operational
  security decisions, incident response, threat hunting, or legal proceedings
- Uninterrupted, secure, or error-free operation
- The reliability, integrity, or authenticity of any third-party data source
  ingested by the tool
- That outputs are free from adversarial manipulation, data poisoning, or
  injection by threat actors or other malicious parties

---

## 6. Third-Party Data Sources

THEORY aggregates data from external sources that Threatcraft does not
own or control. Threatcraft makes no representations regarding:

- The accuracy, reliability, or completeness of any third-party data
- Whether any third-party source has been compromised, manipulated, or
  injected with false or adversarially crafted information
- Whether attribution data reflects current, accurate, or consensus
  intelligence within the security community
- Whether indicators of compromise remain valid, are still associated with
  malicious activity, or have been reassigned to benign parties
- The continued availability of any third-party source or API

**Users are solely responsible for independently verifying any information
produced by THEORY before acting on it in any operational, legal,
investigative, or offensive security context.**

---

## 7. Adversarial Data Injection and Intelligence Poisoning

Threat intelligence ecosystems are themselves targets of adversarial
manipulation. Threatcraft explicitly disclaims all responsibility for:

- False, fabricated, or adversarially injected data present in any
  third-party source ingested by THEORY
- Deliberate misattribution of threat activity to innocent parties,
  organizations, or nation-states by any third party
- Poisoned indicators of compromise that may implicate benign infrastructure
- Coordinated influence operations, disinformation campaigns, or other
  efforts designed to corrupt the threat intelligence ecosystem
- Any harm resulting from a user's reliance on manipulated data that
  THEORY ingested in good faith from a third-party source

This disclaimer applies regardless of whether the manipulation was foreseeable
and regardless of whether Threatcraft was aware of the manipulation at
the time of ingestion.

---

## 8. AI-Generated Content

THEORY optionally uses large language model (LLM) APIs to synthesize vendor
intelligence articles into analyst summaries, to write dossier overviews,
executive summaries and suggestions in incident response playbooks, and — via `theory ask` — to answer natural-language
questions grounded in the user's own locally-recorded data (the correlation
graph and personal research notes). `theory ask` is designed to answer only
from that local data and to say so when something is not recorded, but like
any LLM-mediated feature it is still subject to the limitations below; it is
not a guarantee against hallucination or misstatement of what the local data
actually contains.

THEORY shows a sourced AI statement only when it finds the statement's quote in
the source text. This compares words, not meaning, and does not check whether
the source is right. AI-written suggestions, such as hunt ideas and containment
steps, have no source to check and are labelled as suggestions. Users should be aware that AI-generated content generally:

- May contain hallucinations, inaccuracies, omissions, or misattributions
  not present in the underlying source material
- Does not constitute an authoritative or verified threat intelligence
  assessment
- Should be independently verified against the original sources. Article
  summaries link to the article they are based on
- Is produced by third-party AI providers (including but not limited to
  Anthropic, OpenAI, or locally hosted models) subject to their respective
  terms of service, which the user is responsible for complying with
- May reflect the biases, limitations, or errors of the underlying model

Threatcraft is not responsible for the content, accuracy, implications,
or downstream consequences of any AI-generated synthesis produced by THEORY.
AI summaries are research aids, not authoritative intelligence assessments.

---

## 9. Limitation of Liability

To the maximum extent permitted by applicable law, in no event shall
Threatcraft, its members, contributors, maintainers, or affiliates be
liable for any damages of any kind arising out of or related to the use,
misuse, or inability to use THEORY, including but not limited to:

- Direct, indirect, incidental, special, punitive, or consequential damages
- Loss of data, revenue, profits, or business opportunity
- Reputational harm arising from reliance on inaccurate threat attribution
- Legal liability arising from actions taken based on THEORY outputs
- Damages arising from reliance on AI-generated content
- Damages arising from adversarially manipulated third-party data

This limitation applies regardless of the theory of liability — whether
in contract, tort, negligence, strict liability, or otherwise — and even
if Threatcraft has been advised of the possibility of such damages.

Some jurisdictions do not allow the exclusion of certain warranties or
limitation of liability for certain damages. In such jurisdictions, the
liability of Threatcraft shall be limited to the maximum extent
permitted by law.

---

## 10. Not Legal, Investigative, or Operational Advice

Nothing produced by THEORY constitutes:

- Legal advice or evidence suitable for use in legal or regulatory proceedings
- A definitive attribution assessment suitable for government, law
  enforcement, or intelligence community use
- Operational security guidance that should be followed without independent
  expert review
- A representation that any named threat actor conducted any specific activity
- Medical, financial, or any other form of professional advice

Threat attribution is an inherently probabilistic discipline. THEORY surfaces
aggregated community assessments — it does not make independent attribution
determinations. No output of THEORY should be treated as ground truth.

---

## 11. User Responsibilities

By downloading, installing, or using THEORY, you agree that you are solely
responsible for:

- Ensuring your use complies with all applicable laws in your jurisdiction
  and the jurisdictions in which you operate
- Independently verifying any information before acting on it
- Securing your own API credentials (OTX, GitHub, Anthropic, OpenAI, etc.)
  and complying with each provider's terms of service
- Ensuring any offensive security use is properly authorized in writing
- Any downstream consequences — legal, operational, reputational, or
  otherwise — of decisions made based on THEORY outputs

---

## 12. Open Source License

THEORY is licensed under the MIT License, available in `LICENSE` at the
repository root. The disclaimers in this document supplement and do not
replace the warranty disclaimers in the MIT License. In the event of
conflict between this document and the MIT License, the more protective
provision shall apply.

---

## 13. Governing Law and Dispute Resolution

This disclaimer is governed by the laws of the State of Delaware, United
States, without regard to conflict of law principles. Any disputes arising
from the use of THEORY shall be subject to the exclusive jurisdiction of
the courts of the State of Delaware.

Users outside the United States acknowledge that additional local laws may
apply and are responsible for compliance with those laws. See the applicable
regional addenda (within LEGAL.md) for jurisdiction-specific
provisions.

---

## 14. Changes to This Disclaimer

Threatcraft reserves the right to update this disclaimer at any time
without prior notice. The most current version will be available at:
`github.com/threatcraft-co/theory`

Continued use of THEORY following any update constitutes acceptance of
the revised disclaimer.

---

## Summary (Plain English)

THEORY pulls data from other people's research. We don't create the data —
we aggregate it. If a source is wrong, out of date, manipulated, or
adversarially poisoned, that's not on us. If an AI summary hallucinates
something, verify it against the linked source. Don't make high-stakes
decisions based solely on this tool without doing your own verification.

This tool is for defenders, researchers, students, and authorized security
professionals. If you're doing authorized pentesting or red teaming, that's
your business — just make sure it's actually authorized. If you're using
this tool to harm people, conduct unauthorized access, or abuse the data
in any way, you've violated this agreement and that's on you, not us.

---

*Threatcraft is not a law firm. This document does not constitute legal
advice. Consult a qualified attorney before relying on this disclaimer for
any specific legal purpose or before using THEORY in any high-stakes context.*

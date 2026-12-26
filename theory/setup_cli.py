"""
theory.setup_cli
----------------
    theory setup            check everything, and offer to fix what is missing
    theory setup --check    only report

Safe to run again at any time: it asks before each download, never replaces a
settings file or a key, and never prints a key. Packages are installed by
setup.sh, because this command needs them to run at all.
"""

from __future__ import annotations

import argparse
import getpass
import importlib.metadata
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from theory import bundles, keys, keys_cli
from theory._net import DownloadError
from theory.paths import cache_root, is_repo_checkout

ROOT = Path(__file__).resolve().parent.parent
CLOUD_KEYS = {"ANTHROPIC_API_KEY": "claude", "OPENAI_API_KEY": "openai"}


@dataclass(frozen=True)
class KeyInfo:
    name: str
    unlocks: str
    cost: str
    url: str


# The most useful first, because they are offered in this order.
KEYS = (
    KeyInfo("OTX_API_KEY", "AlienVault OTX reports and indicators", "free",
            "https://otx.alienvault.com/accounts/register"),
    KeyInfo("ABUSECH_API_KEY", "ThreatFox, MalwareBazaar and URLhaus, all with one key", "free",
            "https://auth.abuse.ch/"),
    KeyInfo("ABUSEIPDB_API_KEY", "how often an IP address was reported for abuse", "free, 1,000 checks a day",
            "https://www.abuseipdb.com/account/api"),
    KeyInfo("GREYNOISE_API_KEY", "whether an IP address scans the whole internet or picked its target",
            "free, 50 lookups a week, needs a business email address", "https://www.greynoise.io/plans"),
    KeyInfo("VULDB_API_KEY", "which vulnerabilities an actor uses", "free, a few lookups a day",
            "https://vuldb.com/?register"),
    KeyInfo("NVD_API_KEY", "faster vulnerability scores, which also work without a key", "free",
            "https://nvd.nist.gov/developers/request-an-api-key"),
    KeyInfo("URLSCAN_API_KEY", "more urlscan.io lookups, which also work without a key", "free",
            "https://urlscan.io/user/signup"),
    KeyInfo("ANTHROPIC_API_KEY", "AI summaries from Claude, only with THEORY_LLM=cloud", "paid",
            "https://console.anthropic.com/"),
    KeyInfo("OPENAI_API_KEY", "AI summaries from OpenAI, only with THEORY_LLM=cloud", "paid",
            "https://platform.openai.com/api-keys"),
)

SETTINGS = """\
# THEORY settings, written by `theory setup`. API keys do not belong here:
# they are kept in the system keychain. See them with: theory keys

# Which AI may read profiles: local (Ollama on this computer), off, or cloud
THEORY_LLM={policy}

# With THEORY_LLM=cloud: claude or openai. Empty picks one that has a key
THEORY_LLM_PROVIDER={provider}

# Only needed if Ollama is not using its defaults
# OLLAMA_HOST=http://localhost:11434
# OLLAMA_MODEL=llama3.2
"""


@dataclass
class Report:
    ask: bool
    works: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)      # needed for a normal run
    optional: list[str] = field(default_factory=list)

    def ok(self, text: str) -> None:
        print(f"  ✓ {text}")

    def bad(self, text: str, fix: str) -> None:
        print(f"  ✗ {text}")
        self.missing.append(f"{text}. {fix}")

    def yes(self, question: str) -> bool:
        return self.ask and input(f"  {question} [Y/n] ").strip().lower() in {"", "y", "yes"}


def main(argv: list[str]) -> int:
    """0 if THEORY is ready for a normal run, 1 if something needed is missing."""
    parser = argparse.ArgumentParser(
        prog="theory setup", description="Check everything THEORY needs, and offer to download or set what is missing.")
    parser.add_argument("--check", action="store_true", help="only report; change nothing")
    args = parser.parse_args(argv)
    # Without a terminal there is nobody to ask.
    report = Report(ask=not args.check and sys.stdin.isatty())
    try:
        print("\nTHEORY setup\n\nProgram")
        _program(report)
        git = _git(report)
        print(f"\nData, in {cache_root()}")
        _data(report, git)
        print("\nSettings")
        _settings(report)
        print("\nAPI keys. None is required.")
        _keys(report)
        _summary(report)
    except (KeyboardInterrupt, EOFError):
        print("\n\nStopped. What was already saved stays. Run theory setup again to carry on.\n")
        return 130
    return 1 if report.missing else 0


# ── Program ──────────────────────────────────────────────────────────────────

def _program(report: Report) -> None:
    report.ok(f"Python {platform.python_version()}")
    if sys.prefix == sys.base_prefix:
        print("  ○ Not in a virtual environment. That works, but ./setup.sh makes a separate one for THEORY.")
    else:
        report.ok(f"Virtual environment {sys.prefix}")

    lock = ROOT / "requirements" / "app.lock"
    if not lock.is_file():
        print("  ○ Installed without the source folder, so package versions were not compared.")
        return
    absent, different = _compare_packages(lock.read_text(encoding="utf-8"))
    if not absent and not different:
        report.ok("Every package is installed at its tested version")
        return
    fix = "Run ./setup.sh" if os.name != "nt" else "Repeat the install steps in README.md"
    if absent:
        report.bad(f"Packages not installed: {', '.join(absent)}", fix)
    if different:
        report.bad(f"Packages at another version than tested: {', '.join(different)}", fix)


def _compare_packages(lock: str) -> tuple[list[str], list[str]]:
    """Names from the lock file that are absent here, or have another version."""
    from packaging.requirements import Requirement

    absent, different = [], []
    for line in lock.splitlines():
        if not re.match(r"[A-Za-z0-9]", line):            # hashes and comments
            continue
        wanted = Requirement(line.rstrip("\\ "))
        if wanted.marker and not wanted.marker.evaluate():
            continue
        try:
            installed = importlib.metadata.version(wanted.name)
        except importlib.metadata.PackageNotFoundError:
            absent.append(wanted.name)
            continue
        if not wanted.specifier.contains(installed, prereleases=True):
            different.append(f"{wanted.name} {installed}")
    return absent, different


def _git(report: Report) -> bool:
    # macOS has a git that only offers to install the real one, so run it.
    try:
        works = bool(shutil.which("git")) and subprocess.run(
            ["git", "--version"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        works = False
    if works:
        report.ok("git")
    else:
        fix = "Run: xcode-select --install" if sys.platform == "darwin" else "Get it from https://git-scm.com/"
        report.bad("git is not installed, so the detection rules cannot be downloaded", fix)
    return works


# ── Data ─────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Data:
    name: str
    purpose: str
    size: str
    path: Path                    # there once the download has finished
    fetch: Callable[[], bool]
    needs_git: bool = False
    required: bool = False        # the rest is downloaded when first used, or can be done without


def _all_data() -> list[Data]:
    from collectors.sigma_rules import SIGMA_REPO_PATH, SigmaCollector
    from collectors.yara_rules import YARA_REPO_PATH, YaraRulesCollector

    return [
        Data("MITRE ATT&CK", "techniques, software and campaigns", "50 MB",
             bundles.ATTACK.path, lambda: _download(bundles.ATTACK), required=True),
        Data("MISP Galaxy", "actor names and origins", "1 MB",
             bundles.MISP_GALAXY.path, lambda: _download(bundles.MISP_GALAXY)),
        Data("CISA KEV", "vulnerabilities known to be exploited", "2 MB",
             bundles.KEV.path, lambda: _download(bundles.KEV)),
        Data("SigmaHQ", "detection rules, and the recorded attacks that test them", "65 MB",
             Path(SIGMA_REPO_PATH) / "regression_data", SigmaCollector().update_repo, needs_git=True),
        Data("The YARA-Rules collection", "rules that recognise malware files", "10 MB",
             Path(YARA_REPO_PATH) / ".git", YaraRulesCollector().update_repo, needs_git=True),
    ]


def _download(bundle: bundles.Bundle) -> bool:
    try:
        bundle.download()
        return True
    except DownloadError as exc:
        print(f"    {exc}")
        return False


def _data(report: Report, git: bool) -> None:
    if (ROOT / "pyproject.toml").is_file() and not is_repo_checkout() and not os.environ.get("THEORY_HOME"):
        print(f"  ○ THEORY keeps separate data for when it runs outside {ROOT}.\n"
              f"    To set up the usual folder instead, stop here and first run: cd {ROOT}")
    for item in _all_data():
        if not item.path.exists() and (git or not item.needs_git):
            if report.yes(f"{item.name} is missing: {item.purpose}. Download about {item.size}?"):
                print("    Downloading…", flush=True)
                item.fetch()
        if item.path.exists():
            age = int((time.time() - item.path.stat().st_mtime) // 86400)
            old = f", {age} days old. Refresh with: theory --update-bundles" if age > 30 else ""
            report.ok(f"{item.name}: {item.purpose}{old}")
        elif item.required:
            report.bad(f"{item.name} is missing: {item.purpose} (about {item.size})", "Run theory setup")
        else:
            print(f"  ○ {item.name} is missing: {item.purpose} (about {item.size})")
            report.optional.append(f"{item.name}: {item.purpose}. Run theory setup")


# ── Settings ─────────────────────────────────────────────────────────────────

def _settings(report: Report) -> None:
    from collectors.intelligence_synthesizer import egress_policy

    existing = keys.env_files()
    if existing:
        report.ok(f"{existing[0]} exists and was left as it is")
        if keys_cli.keys_in_files() and keys.keychain_available():
            print("  ○ It holds API keys. Move them to the keychain with: theory keys import")
    elif not (ROOT / "pyproject.toml").is_file():
        print("  ○ No settings file, so the defaults are used")
    elif not report.ask:
        print("  ○ No .env file, so the defaults are used. theory setup can write one")
    else:
        policy, provider = _ask_ai()
        path = ROOT / ".env"
        # Fails if the file has appeared meanwhile, and only its owner can read it.
        handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(SETTINGS.format(policy=policy, provider=provider))
        os.environ.setdefault("THEORY_LLM", policy)
        os.environ.setdefault("THEORY_LLM_PROVIDER", provider)
        report.ok(f"Wrote {path}")
    print(f"  ✓ AI: {egress_policy()}")


def _ask_ai() -> tuple[str, str]:
    print("  THEORY can use AI to summarise articles and write overviews:\n"
          "    local   a model on this computer, through Ollama. Free, and nothing leaves it\n"
          "    off     no AI. Everything else still works\n"
          "    cloud   Claude or OpenAI, with your own paid key. Profiles are sent to them")
    policy = _choose("Which one?", ("local", "off", "cloud"))
    return policy, _choose("Whose?", ("claude", "openai")) if policy == "cloud" else ""


def _choose(question: str, options: tuple[str, ...]) -> str:
    """One of the options. Enter picks the first."""
    while True:
        answer = input(f"  {question} {', '.join(options)} [{options[0]}] ").strip().lower() or options[0]
        if answer in options:
            return answer
        print(f"  Type one of: {', '.join(options)}")


# ── Keys ─────────────────────────────────────────────────────────────────────

def _keys(report: Report) -> None:
    from collectors.intelligence_synthesizer import egress_policy

    try:
        in_keychain = keys.stored()
    except keys.KeychainError as exc:
        print(f"  ✗ The keychain could not be read: {exc}")
        report.missing.append("The keychain could not be read. Unlock it, then run theory setup")
        return
    in_files = keys_cli.keys_in_files()
    absent = []
    for info in KEYS:
        places = keys_cli.places_of(info.name, in_keychain, in_files)
        if places:
            report.ok(f"{info.name}: set, in the {places[0]}")
        else:
            absent.append(info)
            print(f"  ○ {info.name}: missing\n      {info.unlocks} ({info.cost})\n      {info.url}")

    provider = os.environ.get("THEORY_LLM_PROVIDER", "").strip().lower()
    offered = [
        info for info in absent
        if info.name not in CLOUD_KEYS
        or (egress_policy() == "cloud" and provider in {"", CLOUD_KEYS[info.name]})
    ]
    if report.ask and offered:
        print()
        if not keys.keychain_available():
            print("  There is no system keychain here. Put keys in .env instead.")
        elif report.yes("Add missing keys now? You can skip any of them."):
            print("  Nothing shows while you paste. Press Enter alone to skip a key.\n")
            for info in offered:
                if _enter(info):
                    absent.remove(info)
    skipped = [info.name for info in absent if info.name not in CLOUD_KEYS]
    if skipped:
        report.optional.append(f"API keys: {', '.join(skipped)}. Add them with theory setup, or theory keys set NAME")


def _enter(info: KeyInfo) -> bool:
    print(f"  {info.name}: {info.unlocks} ({info.cost})\n  Get it at {info.url}")
    while True:
        value = getpass.getpass("  Paste the key: ").strip()
        if not value:
            print("  Skipped\n")
            return False
        # A pasted command or "NAME=key" line would otherwise be saved as the key.
        if re.search(r"\s", value) or value.startswith(f"{info.name}="):
            print("  That is not only a key, so it was not saved. Paste just the key, or press Enter to skip.")
            continue
        try:
            keys.store(info.name, value)
        except keys.KeychainError as exc:
            print(f"  ✗ Not saved: {exc}\n")
            return False
        print(f"  ✓ Saved in the {keys.keychain_name()}\n")
        return True


# ── Summary ──────────────────────────────────────────────────────────────────

def _summary(report: Report) -> None:
    from collectors.intelligence_synthesizer import egress_policy, load_provider
    from theory.sources import SOURCES

    data = {"mitre": bundles.ATTACK.path.is_file()}
    data |= {name: item.path.exists() for name, item in zip(("sigma", "yara"), _all_data()[-2:], strict=True)}
    has_ai = load_provider() is not None
    ready = [
        s for s in SOURCES
        if data.get(s.key, True)
        and (not s.key_required or keys.get(s.key_env))
        and (s.key != "vendor" or has_ai)
    ]
    report.works.append(f"Dossiers from {len(ready)} of {len(SOURCES)} sources")
    if data["sigma"]:
        report.works.append("Testing detection rules on recorded attacks")
    if has_ai:
        report.works.append("AI summaries")
    elif egress_policy() == "cloud":
        report.optional.append("AI summaries: add ANTHROPIC_API_KEY or OPENAI_API_KEY with theory setup")
    elif egress_policy() == "local":
        report.optional.append(
            "AI summaries: install Ollama from https://ollama.com/download, then run: ollama pull llama3.2")
    if not _has_accounts():
        report.optional.append(
            "Sign-in for the web page, needed before it gets a public address: theory users add --help")

    print("\nWorks now")
    for line in report.works:
        print(f"  ✓ {line}")
    if report.missing:
        print("\nStill needed")
        for line in report.missing:
            print(f"  ✗ {line}")
    if report.optional:
        print("\nOptional, not set up")
        for line in report.optional:
            print(f"  ○ {line}")
    if not report.missing:
        activate = ""
        if sys.prefix != sys.base_prefix and os.name != "nt" and not os.environ.get("VIRTUAL_ENV"):
            activate = f"  source {os.path.relpath(sys.prefix)}/bin/activate\n"
        print(f"\nReady. Start the web page with:\n{activate}  theory serve")
    print()


def _has_accounts() -> bool:
    from theory.accounts import AccountError, Accounts

    try:
        return Accounts().enabled()
    except AccountError:                  # made by a newer THEORY, so it has some
        return True

"""The lock files must match pyproject.toml, or people install the wrong thing."""

import re
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
EXTRAS = PROJECT["project"]["optional-dependencies"]
RUNTIME = PROJECT["project"]["dependencies"] + EXTRAS["serve"] + EXTRAS["detect"]
RUNTIME = RUNTIME + PROJECT["build-system"]["requires"]
NEEDS = {"app.lock": RUNTIME, "dev.lock": RUNTIME + EXTRAS["dev"]}
HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}")


def read_lock(name: str) -> dict[str, tuple[Requirement, int]]:
    """Package name -> (its pinned requirement, number of hashes)."""
    text = (ROOT / "requirements" / name).read_text()
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    locked = {}
    for entry in text.replace("\\\n", " ").splitlines():
        if not entry.strip():
            continue
        req = Requirement(entry.split(" --hash")[0])
        key = canonicalize_name(req.name)
        assert key not in locked, f"{key} is locked twice in {name}"
        locked[key] = (req, len(HASH.findall(entry)))
    return locked


@pytest.mark.parametrize("name", NEEDS)
def test_every_package_has_one_exact_version_and_a_hash(name):
    for package, (req, hashes) in read_lock(name).items():
        assert [s.operator for s in req.specifier] == ["=="], f"{package} is not pinned"
        assert "*" not in str(req.specifier) and req.url is None, f"{package} is not pinned"
        assert hashes, f"{package} has no hash"


@pytest.mark.parametrize("name", NEEDS)
def test_lock_satisfies_pyproject(name):
    locked = read_lock(name)
    for line in NEEDS[name]:
        need = Requirement(line)
        entry = locked.get(canonicalize_name(need.name))
        assert entry, f"{need.name} is missing from {name}: run scripts/update-locks.sh"
        version = next(iter(entry[0].specifier)).version
        assert need.specifier.contains(version, prereleases=True), (
            f"{name} has {need.name} {version}, but pyproject.toml needs {need.specifier}: "
            "run scripts/update-locks.sh"
        )


def test_both_locks_agree():
    app, dev = read_lock("app.lock"), read_lock("dev.lock")
    assert {name: str(entry[0]) for name, entry in app.items()} == {
        name: str(dev[name][0]) for name in app
    }

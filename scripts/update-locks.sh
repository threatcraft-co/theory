#!/usr/bin/env bash
# Rebuild the lock files in requirements/ from pyproject.toml.
#
#   scripts/update-locks.sh             after changing a dependency in pyproject.toml
#   scripts/update-locks.sh --upgrade   move every package to a newer version
#
# Releases less than seven days old are left out, because a hijacked release
# is usually found and removed within days. To take an urgent security fix
# sooner:
#
#   scripts/update-locks.sh --upgrade-package NAME --exclude-newer-package 'NAME=0 days'
#
# Needs uv: https://docs.astral.sh/uv/
set -euo pipefail
cd "$(dirname "$0")/.."

export UV_CUSTOM_COMPILE_COMMAND="scripts/update-locks.sh"

lock() {
    uv pip compile --quiet --universal --python-version 3.11 --generate-hashes \
        --no-config --default-index https://pypi.org/simple \
        --exclude-newer "7 days" "$@"
}

lock "$@" --extra serve --extra detect \
    pyproject.toml requirements/build.in -o requirements/app.lock

# The development lock takes its shared versions from the one above, so tests
# run on the versions people install.
lock "$@" --extra serve --extra detect --extra dev --constraint requirements/app.lock \
    pyproject.toml requirements/build.in -o requirements/dev.lock

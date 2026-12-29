#!/usr/bin/env bash
# Builds the package and installs the wheel into a fresh virtual environment,
# the way a user would. Needs network access for pip.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -m venv "$work/tools"
"$work/tools/bin/pip" install --quiet build twine
"$work/tools/bin/python" -m build --outdir "$work/dist" "$root"  # the wheel is built from the sdist
"$work/tools/bin/twine" check --strict "$work"/dist/*

python3 -m venv "$work/user"
"$work/user/bin/pip" install --quiet "$work"/dist/*.whl
cp "$root/scripts/smoke.py" "$work/smoke.py"
(cd "$work" && "$work/user/bin/python" smoke.py)

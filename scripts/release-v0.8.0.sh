#!/usr/bin/env bash
# Local preflight only. The v0.8.0 tag workflow owns publication and the
# GitHub release draft. A second publisher would race the workflow.
set -euo pipefail
CDPATH='' cd -P -- "$(dirname -- "$0")/.."
changes=$(git status --porcelain)
[[ -z "$changes" ]] || { echo "A clean checkout is required." >&2; exit 1; }

# Package all public crates together so Cargo can resolve the new lockstep
# versions before they reach crates.io. Keep private packages out of the set.
python3 - <<'PY'
import json
import subprocess

metadata = json.loads(subprocess.check_output([
    "cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"
]))
packages = [
    p for p in metadata["packages"]
    if p["publish"] is None or "crates-io" in p["publish"]
]
if not packages or any(p["version"] != "0.8.0" for p in packages):
    raise SystemExit("Expected all public crates at 0.8.0")
args = [arg for p in packages for arg in ("-p", p["name"])]
subprocess.run(["cargo", "package", "--locked", *args], check=True)
PY
just check
just publish-check
echo "Local checks passed. No tag, upload or release was created."

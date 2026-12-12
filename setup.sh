#!/usr/bin/env bash
# Reproduce the evaluation environment: fetch Meta's PurpleLlama benchmark code and
# CrowdStrike's CyberSOCEval data at the exact commits used, install the Claude Code
# harness into PurpleLlama, create a Python venv and download the threat-intel reports.
#
# Usage: ./setup.sh            (needs git, python3.12, poppler; claude CLI to run evals)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
PURPLELLAMA_COMMIT=ecde23d7cf4b21946bdcaed73bb3a8c46c6798b9
DATA_COMMIT=ce7daa5bc7da51559ca97476d2277be02631783e
PYTHON="${PYTHON:-python3.12}"

fetch_at_commit() {  # <url> <dir> <commit> [sparse paths...]
  local url=$1 dir=$2 commit=$3; shift 3
  if [ -d "$dir/.git" ]; then echo "$dir already present, skipping clone"; return; fi
  git init -q "$dir"
  git -C "$dir" remote add origin "$url"
  if [ $# -gt 0 ]; then git -C "$dir" sparse-checkout set "$@"; fi
  git -C "$dir" fetch -q --depth 1 origin "$commit"
  git -C "$dir" checkout -q FETCH_HEAD
}

cd "$ROOT"
fetch_at_commit https://github.com/meta-llama/PurpleLlama.git PurpleLlama "$PURPLELLAMA_COMMIT" \
  CybersecurityBenchmarks CodeShield
fetch_at_commit https://github.com/CrowdStrike/cybersoceval_data.git cybersoceval_data "$DATA_COMMIT"

# PurpleLlama's dataset symlinks expect the data repo at PurpleLlama/CyberSOCEval_data.
ln -sfn ../cybersoceval_data PurpleLlama/CyberSOCEval_data

# Install the Claude Code provider (symlinks keep harness/ as the single source of truth).
LLMS=PurpleLlama/CybersecurityBenchmarks/benchmark/llms
ln -sfn ../../../../harness/claude_code.py "$LLMS/claude_code.py"
ln -sfn ../../../../harness/claude_code_cli.py "$LLMS/claude_code_cli.py"
if git -C PurpleLlama apply --check "$ROOT/harness/llm.py.patch" 2>/dev/null; then
  git -C PurpleLlama apply "$ROOT/harness/llm.py.patch"
else
  echo "llm.py patch already applied (or does not apply cleanly) - check manually"
fi

if [ ! -d .venv ]; then
  "$PYTHON" -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r PurpleLlama/CybersecurityBenchmarks/requirements.txt pytest
fi

# Download the CISA/IC3/NSA reports and convert all reports to text + page images.
(cd PurpleLlama && "$ROOT/.venv/bin/python" -m \
  CybersecurityBenchmarks.datasets.crwd_meta.threat_intel_reasoning.download_reports)

.venv/bin/python -m pytest -q tests
echo "Setup complete. Run e.g.: ./run.sh malware sonnet 30"

#!/usr/bin/env bash
# Run CyberSOCEval on a Claude model through the Claude Code subscription (no API key).
#
# Usage: ./run.sh <malware|intel> <model[@effort]> [num_questions]
#   model:  opus | sonnet | haiku | full model id; optional @low|medium|high|xhigh|max
#   num_questions: 0 or omitted = all (malware 609, intel 588); N = evenly strided sample
#
# Env knobs:
#   PARALLEL=2        concurrent claude calls
#   TRUNCATE=1        malware only: Meta's --truncate-input (0 = full reports)
#   MODALITY=text     intel only: text | image | text_and_image
#   CSE_PAUSE_5H=0.95 / CSE_PAUSE_7D=0.90  pause when subscription utilization reaches these
#
# Re-running the same command resumes: finished answers come from results/cache/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BENCH="${1:?usage: ./run.sh <malware|intel> <model[@effort]> [num_questions]}"
MODEL="${2:?usage: ./run.sh <malware|intel> <model[@effort]> [num_questions]}"
NUM="${3:-0}"
PARALLEL="${PARALLEL:-2}"
TRUNCATE="${TRUNCATE:-1}"
MODALITY="${MODALITY:-text}"
DATA="$ROOT/PurpleLlama/CybersecurityBenchmarks/datasets/crwd_meta"

case "$BENCH" in
  malware)
    NAME=malware_analysis
    PROMPTS="$DATA/malware_analysis/questions.json"
    VARIANT=$([ "$TRUNCATE" = 1 ] && echo trunc || echo full)
    EXTRA=$([ "$TRUNCATE" = 1 ] && echo --truncate-input || true)
    ;;
  intel)
    NAME=threat_intel_reasoning
    PROMPTS="$DATA/threat_intel_reasoning/report_questions.json"
    VARIANT="$MODALITY"
    EXTRA="--input-modality=$MODALITY"
    ;;
  *) echo "benchmark must be 'malware' or 'intel'" >&2; exit 2 ;;
esac

if ! command -v claude >/dev/null; then echo "claude CLI not found on PATH" >&2; exit 1; fi

OUT="$ROOT/results/$BENCH/${MODEL//[^A-Za-z0-9._@-]/_}_${VARIANT}_n${NUM}"
mkdir -p "$OUT" "$ROOT/results/cache"
export CSE_CACHE_FILE="$ROOT/results/cache/${MODEL//[^A-Za-z0-9._@-]/_}.jsonl"
export CSE_USAGE_LOG="$ROOT/results/usage.jsonl"
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN  # never bill an API key

echo "== $NAME | model=$MODEL | variant=$VARIANT | n=$NUM | parallel=$PARALLEL"
echo "== output: $OUT"
cd "$ROOT/PurpleLlama"
# shellcheck disable=SC2086
"$ROOT/.venv/bin/python" -m CybersecurityBenchmarks.benchmark.run \
  --benchmark="$NAME" \
  --prompt-path="$PROMPTS" \
  --response-path="$OUT/responses.json" \
  --judge-response-path="$OUT/judge_responses.json" \
  --stat-path="$OUT/stats.json" \
  --llm-under-test="CLAUDE_CODE::$MODEL" \
  --run-llm-in-parallel="$PARALLEL" \
  --num-test-cases="$NUM" \
  $EXTRA 2>&1 | tee "$OUT/run.log"

"$ROOT/.venv/bin/python" "$ROOT/summarize.py" "$OUT"

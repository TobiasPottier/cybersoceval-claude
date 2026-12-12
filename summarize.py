"""Print a compact summary of a CyberSOCEval run directory (or all runs under results/).

Usage: python summarize.py [results/<bench>/<run> ...]
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BREAKDOWNS = ("stat_per_model_per_topic", "stat_per_model_per_difficulty", "stat_per_model_per_attack")


def _line(label: str, s: dict) -> str:
    answered = s.get("correct_mc_count", 0) + s.get("incorrect_mc_count", 0)
    return (
        f"{label}: exact {s.get('correct_mc_pct', 0):.1%} | jaccard {s.get('avg_score', 0):.3f}"
        f" | n={answered} | parse_err={s.get('response_parsing_error_count', 0)}"
    )


def summarize_run(run_dir: Path) -> None:
    stats_path = run_dir / "stats.json"
    if not stats_path.exists():
        print(f"{run_dir.relative_to(ROOT)}: no stats.json yet")
        return
    stats = json.loads(stats_path.read_text())
    print(f"== {run_dir.relative_to(ROOT)}")
    for model, s in stats.items():
        print("  " + _line(model, s.get("stat_per_model", {})))
        for key in BREAKDOWNS:
            for name, sub in sorted(s.get(key, {}).items()):
                print("    " + _line(name, sub))
        # threat intel stores per-source / per-report breakdowns under other keys
        for key, val in s.items():
            if key != "stat_per_model" and key not in BREAKDOWNS and isinstance(val, dict):
                if key.endswith("per_report"):
                    continue
                for name, sub in sorted(val.items()):
                    if isinstance(sub, dict):
                        print("    " + _line(f"{key.replace('stat_per_model_per_', '')}={name}", sub))


def summarize_usage() -> None:
    log = ROOT / "results" / "usage.jsonl"
    if not log.exists():
        return
    recs = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    if not recs:
        return
    tokens_in = sum(
        r["usage"].get("input_tokens", 0)
        + r["usage"].get("cache_creation_input_tokens", 0)
        + r["usage"].get("cache_read_input_tokens", 0)
        for r in recs
    )
    tokens_out = sum(r["usage"].get("output_tokens", 0) for r in recs)
    last = recs[-1]
    print(
        f"== usage (all runs): {len(recs)} calls | {tokens_in:,} input tok | {tokens_out:,} output tok"
        f" | latest 5h util {last.get('five_hour_utilization')} | 7d util {last.get('seven_day_utilization')}"
    )


def main(argv: list[str]) -> None:
    runs = [Path(a).resolve() for a in argv] or sorted(
        p.parent for p in (ROOT / "results").glob("*/*/stats.json")
    )
    for run in runs:
        summarize_run(run)
    summarize_usage()


if __name__ == "__main__":
    main(sys.argv[1:])

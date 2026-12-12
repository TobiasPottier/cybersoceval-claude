"""Aggregate the raw per-call usage log (results/usage.jsonl, not published) into
results/final/usage_summary.json. Only aggregate token/latency figures are kept.

Usage: python analysis/usage_summary.py
"""

import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def tokens_in(u: dict) -> int:
    return u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0)


def main() -> None:
    recs = [json.loads(line) for line in (ROOT / "results/usage.jsonl").read_text().splitlines() if line.strip()]
    out = {}
    for model in ("sonnet", "opus"):
        all_calls = [r for r in recs if r["model"] == model]
        ok = [r for r in all_calls if not r["is_error"]]
        thinking = [r["usage"].get("output_tokens_details", {}).get("thinking_tokens", 0) for r in ok]
        out[model] = {
            "calls": len(ok),
            "failed_calls_retried": len(all_calls) - len(ok),
            "resolved_model_ids": sorted({m for r in ok for m in r["resolved_models"]}),
            "input_tokens": sum(tokens_in(r["usage"]) for r in ok),
            "output_tokens": sum(r["usage"].get("output_tokens", 0) for r in ok),
            "calls_with_thinking": sum(t > 0 for t in thinking),
            "mean_thinking_tokens": statistics.mean(thinking),
            "median_output_tokens": statistics.median(r["usage"].get("output_tokens", 0) for r in ok),
            "median_latency_s": statistics.median(r["duration_ms"] for r in ok) / 1000,
            "list_price_usd": sum(r["cost_usd_list_price"] or 0 for r in ok),
        }
    path = ROOT / "results/final/usage_summary.json"
    path.write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()

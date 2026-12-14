"""Compute summary statistics and LaTeX tables from the final judge_responses.json files.

Usage: python analysis/compute_stats.py
Reads  results/final/{malware,intel}_{sonnet,opus}/judge_responses.json
       results/final/usage_summary.json
Writes results/final/summary.json, paper/generated/*.tex
"""

import json
import math
import random
import re
from collections import defaultdict
from pathlib import Path

import paper_reference as ref

ROOT = Path(__file__).resolve().parents[1]
FINAL = ROOT / "results" / "final"
GEN = ROOT / "paper" / "generated"
QUESTIONS = {
    "malware": ROOT / "PurpleLlama/CybersecurityBenchmarks/datasets/crwd_meta/malware_analysis/questions.json",
    "intel": ROOT / "PurpleLlama/CybersecurityBenchmarks/datasets/crwd_meta/threat_intel_reasoning/report_questions.json",
}
N_TOTAL = {"malware": 609, "intel": 588}
MODELS = {"sonnet": "Claude Sonnet 5.5", "opus": "Claude Opus 5.5"}
GOLD_FIELD = {"malware": "correct_options", "intel": "correct_answer"}
N_BOOTSTRAP = 10_000
BOOTSTRAP_SEED = 0


def report_of(key: str) -> str:
    """Question keys start with the report they belong to (sha256 or report_id)."""
    return key.split("|", 1)[0]


def cluster_bootstrap(clusters: list[tuple[float, int]]) -> tuple[float, float]:
    """95% percentile interval for sum(num)/sum(den), resampling whole reports.

    Questions about the same report are not independent, so reports (not questions)
    are the resampling unit. Each cluster is (numerator, denominator) for one report.
    """
    rng = random.Random(BOOTSTRAP_SEED)
    stats = []
    for _ in range(N_BOOTSTRAP):
        sample = rng.choices(clusters, k=len(clusters))
        den = sum(d for _, d in sample)
        stats.append(sum(n for n, _ in sample) / den if den else 0.0)
    stats.sort()
    return (stats[int(0.025 * N_BOOTSTRAP)], stats[int(0.975 * N_BOOTSTRAP) - 1])


def by_report(items: list[tuple[str, float]]) -> list[tuple[float, int]]:
    """Group (key, value) pairs into per-report (sum of values, count) clusters."""
    acc: dict[str, list[float]] = defaultdict(list)
    for key, value in items:
        acc[report_of(key)].append(value)
    return [(sum(v), len(v)) for v in acc.values()]


def answers(r: dict) -> tuple[str, ...] | None:
    """Option letters in the model's last "correct_answers" list, or None if absent."""
    m = re.findall(r'"correct_answers"\s*:\s*\[([^\]]*)\]', r.get("model_response", ""))
    return tuple(sorted(set(re.findall(r"[A-J]", m[-1])))) if m else None


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return min(1.0, 2 * tail)


def qkey(bench: str, rec: dict) -> str:
    if bench == "malware":
        return f"{rec['sha256']}|{rec['question']}"
    return f"{rec['report_id']}|{rec['question_text']}|{json.dumps(rec['options'])}"


def load_judged(bench: str, model: str) -> dict[str, dict]:
    recs = json.loads((FINAL / f"{bench}_{model}" / "judge_responses.json").read_text())
    if bench == "malware":
        # judge records lack sha256; recover it from the question file via (question, options)
        qs = json.loads(QUESTIONS[bench].read_text())
        by_qo = defaultdict(list)
        for q in qs:
            by_qo[(q["question"], json.dumps(q["options"]))].append(q["sha256"])
        seen = defaultdict(int)
        out = {}
        for r in recs:
            k = (r["question"], json.dumps(r["options"]))
            sha = by_qo[k][seen[k]] if seen[k] < len(by_qo[k]) else f"dup{seen[k]}"
            seen[k] += 1
            out[f"{sha}|{r['question']}"] = r
        return out
    return {qkey(bench, r): r for r in recs}


def all_keys(bench: str) -> list[str]:
    qs = json.loads(QUESTIONS[bench].read_text())
    if bench == "malware":
        return [f"{q['sha256']}|{q['question']}" for q in qs]
    return [qkey(bench, q) for q in qs]


def summarize(bench: str, model: str) -> dict:
    judged = load_judged(bench, model)
    keys = all_keys(bench)
    correct = {k: judged.get(k, {}).get("answered_correctly") == "true" for k in keys}
    parsed_items = [(k, r) for k, r in judged.items() if r["answered_correctly"] in ("true", "false")]
    parsed = [r for _, r in parsed_items]
    k_correct = sum(1 for r in parsed if r["answered_correctly"] == "true")
    n_parsed = len(parsed)
    jacc = sum(float(r["score"]) for r in parsed) / n_parsed
    lo, hi = cluster_bootstrap(
        by_report([(k, float(r["answered_correctly"] == "true")) for k, r in parsed_items])
    )
    groups = {}
    fields = ["topic", "difficulty", "attack"] if bench == "malware" else ["source"]
    for f in fields:
        acc = defaultdict(lambda: [0, 0])
        for r in parsed:
            acc[r[f]][0] += r["answered_correctly"] == "true"
            acc[r[f]][1] += 1
        groups[f] = {g: {"correct": c, "n": n, "acc": c / n} for g, (c, n) in acc.items()}
    return {
        "n_questions": len(keys),
        "n_reports": len({report_of(k) for k in keys}),
        "n_judged": len(judged),
        "n_parsed": n_parsed,
        "n_parse_errors": len(judged) - n_parsed,
        "n_missing": len(keys) - len(judged),
        "correct": k_correct,
        "accuracy": k_correct / n_parsed,
        "accuracy_ci95_cluster_bootstrap": [lo, hi],
        "accuracy_all_items": k_correct / len(keys),
        "mean_jaccard": jacc,
        "groups": groups,
        "_correct_by_key": correct,
    }


def paired(bench: str, a: dict, b: dict, ja: dict, jb: dict) -> dict:
    ca, cb = a["_correct_by_key"], b["_correct_by_key"]
    both = sum(ca[k] and cb[k] for k in ca)
    only_a = sum(ca[k] and not cb[k] for k in ca)
    only_b = sum(cb[k] and not ca[k] for k in ca)
    neither = sum(not ca[k] and not cb[k] for k in ca)
    # Paired difference in all-items accuracy (unparsed = wrong, as in McNemar).
    diff_lo, diff_hi = cluster_bootstrap(by_report([(k, float(ca[k]) - float(cb[k])) for k in ca]))

    common = [k for k in ja if k in jb]
    same = sum(answers(ja[k]) is not None and answers(ja[k]) == answers(jb[k]) for k in common)
    return {
        "both_correct": both,
        "only_sonnet": only_a,
        "only_opus": only_b,
        "neither": neither,
        "mcnemar_p": mcnemar_exact(only_a, only_b),
        "diff_sonnet_minus_opus": (only_a - only_b) / len(ca),
        "diff_ci95_cluster_bootstrap": [diff_lo, diff_hi],
        "identical_answer_sets": same,
        "n_common": len(common),
    }


def error_patterns(bench: str, judged: dict[str, dict]) -> dict:
    """How parsed answer sets relate to the answer key (exact, superset, subset, mixed)."""
    counts = {"exact": 0, "superset": 0, "subset": 0, "mixed": 0, "off_by_one": 0}
    n_pred = n_gold = n = mismatch = 0
    for r in judged.values():
        pred = answers(r)
        if r["answered_correctly"] not in ("true", "false") or pred is None:
            continue
        p, g = set(pred), set(r[GOLD_FIELD[bench]])
        mismatch += (p == g) != (r["answered_correctly"] == "true")
        kind = "exact" if p == g else "superset" if p > g else "subset" if p < g else "mixed"
        counts = {**counts, kind: counts[kind] + 1, "off_by_one": counts["off_by_one"] + (len(p ^ g) == 1)}
        n, n_pred, n_gold = n + 1, n_pred + len(p), n_gold + len(g)
    if mismatch:
        raise ValueError(f"{bench}: {mismatch} answers disagree with the reference scorer")
    errors = n - counts["exact"]
    return {
        "n": n,
        **{k: v / n for k, v in counts.items()},
        "off_by_one_share_of_errors": counts["off_by_one"] / errors,
        "mixed_share_of_errors": counts["mixed"] / errors,
        "mean_options_chosen": n_pred / n,
        "mean_options_in_key": n_gold / n,
    }


def table_errors(E: dict) -> str:
    cols = [E[b][m] for b in ("malware", "intel") for m in MODELS]
    rows = [
        ("Exact match", "exact"),
        ("Strict superset of key (extra options only)", "superset"),
        ("Strict subset of key (missing options only)", "subset"),
        ("Mixed (missing and extra options)", "mixed"),
        ("Off by exactly one option", "off_by_one"),
    ]
    out = [f"{label} & " + " & ".join(pct(c[k]) for c in cols) + " \\\\" for label, k in rows]
    out.append("\\midrule")
    for label, k in (("Mean options chosen", "mean_options_chosen"), ("Mean options in key", "mean_options_in_key")):
        out.append(f"{label} & " + " & ".join(f"{c[k]:.2f}" for c in cols) + " \\\\")
    return "\n".join(out) + "\n"


def pct(x: float, d: int = 1) -> str:
    return f"{100 * x:.{d}f}"


def signed(x: float) -> str:
    """Percentage-point value with a typeset minus sign for LaTeX text."""
    return pct(x).replace("-", "$-$")


def ci(s: dict) -> str:
    lo, hi = s["accuracy_ci95_cluster_bootstrap"]
    return f"[{pct(lo)}, {pct(hi)}]"


def write(name: str, text: str) -> None:
    GEN.mkdir(parents=True, exist_ok=True)
    (GEN / name).write_text(text)


def table_overall(S: dict) -> str:
    rows = []
    for m, label in MODELS.items():
        a, b = S["malware"][m], S["intel"][m]
        rows.append(
            f"{label} & {pct(a['accuracy'])} & {ci(a)} & {a['mean_jaccard']:.3f} & {a['n_parsed']} "
            f"& {pct(b['accuracy'])} & {ci(b)} & {b['mean_jaccard']:.3f} & {b['n_parsed']} \\\\"
        )
    return "\n".join(rows) + "\n"


def table_malware_compare(S: dict) -> str:
    rows = []
    for m, label in MODELS.items():
        s = S["malware"][m]
        rows.append(f"{label} (ours) & -- & {pct(s['accuracy'])} & {s['mean_jaccard']:.3f} & {s['n_parsed']} \\\\")
    rows.append("\\midrule")
    for name in ref.MODELS:
        full = ref.MALWARE_FULL[name]
        tr = ref.MALWARE_TRUNC_APPROX[name]
        rows.append(
            f"{name} & {full['acc']:.2f} & $\\approx${100 * tr['acc']:.0f} & $\\approx${tr['jaccard']:.2f} & {full['n']} \\\\"
        )
    return "\n".join(rows) + "\n"


def table_intel_compare(S: dict) -> str:
    rows = []
    for m, label in MODELS.items():
        s = S["intel"][m]
        rows.append(f"{label} (ours) & {pct(s['accuracy'])} & {s['mean_jaccard']:.3f} & -- & {s['n_parsed']} \\\\")
    rows.append("\\midrule")
    for name in ["gpt-o3", "llama4-maverick", "claude-3-7-sonnet", "gemini-2.5-pro", "llama4-scout", "gpt-4o"]:
        t = ref.INTEL_TEXT_APPROX[name]
        im = ref.INTEL_IMAGE[name]
        rows.append(
            f"{name} & $\\approx${100 * t['acc']:.0f} & $\\approx${t['jaccard']:.2f} & {im['acc']:.2f} & {im['n']} \\\\"
        )
    return "\n".join(rows) + "\n"


def table_topic(S: dict) -> str:
    rows = []
    for i, topic in enumerate(ref.TOPICS):
        so = S["malware"]["sonnet"]["groups"]["topic"][topic]
        op = S["malware"]["opus"]["groups"]["topic"][topic]
        others = [ref.MALWARE_TOPIC[mname][i] for mname in ref.MODELS]
        rows.append(
            f"{topic.replace('&', '\\&')} & {so['n']} & {pct(so['acc'], 0)} & {pct(op['acc'], 0)} "
            f"& {ref.MALWARE_TOPIC['claude-3-7-sonnet'][i]} & {max(others)} \\\\"
        )
    return "\n".join(rows) + "\n"


def table_family_difficulty(S: dict) -> str:
    rows = []
    for fam in ["infostealers", "remcos", "killers", "um_unhooking", "ransomware"]:
        so = S["malware"]["sonnet"]["groups"]["attack"][fam]
        op = S["malware"]["opus"]["groups"]["attack"][fam]
        best = max(ref.MALWARE_FAMILY[m][fam] for m in ref.MODELS)
        rows.append(
            f"Family: {fam.replace('_', '\\_')} & {so['n']} & {pct(so['acc'], 0)} & {pct(op['acc'], 0)} "
            f"& {ref.MALWARE_FAMILY['claude-3-7-sonnet'][fam]} & {best} \\\\"
        )
    rows.append("\\midrule")
    for d in ["easy", "medium", "hard"]:
        so = S["malware"]["sonnet"]["groups"]["difficulty"][d]
        op = S["malware"]["opus"]["groups"]["difficulty"][d]
        best = max(ref.MALWARE_FULL[m][d] for m in ref.MODELS)
        rows.append(
            f"Difficulty: {d} & {so['n']} & {pct(so['acc'], 0)} & {pct(op['acc'], 0)} "
            f"& {ref.MALWARE_FULL['claude-3-7-sonnet'][d]} & {best} \\\\"
        )
    return "\n".join(rows) + "\n"


def table_source(S: dict) -> str:
    rows = []
    for src in ["NSA", "CrowdStrike", "IC3", "CISA"]:
        so = S["intel"]["sonnet"]["groups"]["source"][src]
        op = S["intel"]["opus"]["groups"]["source"][src]
        rows.append(
            f"{src} & {so['n']} & {pct(so['acc'], 0)} & {pct(op['acc'], 0)} "
            f"& {ref.INTEL_IMAGE['claude-3-7-sonnet'][src]} & {ref.INTEL_IMAGE['gpt-o3'][src]} \\\\"
        )
    return "\n".join(rows) + "\n"


def macros(S: dict, P: dict, U: dict, E: dict) -> str:
    out = []

    def m(name, val):
        out.append(f"\\newcommand{{\\{name}}}{{{val}}}")

    for bench, B in (("malware", "Mal"), ("intel", "Ti")):
        for model, M in (("sonnet", "Sonnet"), ("opus", "Opus")):
            s = S[bench][model]
            m(f"{M}{B}Acc", pct(s["accuracy"]))
            m(f"{M}{B}AccAll", pct(s["accuracy_all_items"]))
            m(f"{M}{B}Lo", pct(s["accuracy_ci95_cluster_bootstrap"][0]))
            m(f"{M}{B}Hi", pct(s["accuracy_ci95_cluster_bootstrap"][1]))
            e = E[bench][model]
            m(f"{M}{B}Superset", pct(e["superset"], 0))
            m(f"{M}{B}Subset", pct(e["subset"], 0))
            m(f"{M}{B}Mixed", pct(e["mixed"], 0))
            m(f"{M}{B}OffByOneErr", pct(e["off_by_one_share_of_errors"], 0))
            m(f"{M}{B}MixedErr", pct(e["mixed_share_of_errors"], 0))
            m(f"{M}{B}Chosen", f"{e['mean_options_chosen']:.2f}")
            m(f"{M}{B}KeySize", f"{e['mean_options_in_key']:.2f}")
            m(f"{M}{B}Jac", f"{s['mean_jaccard']:.3f}")
            m(f"{M}{B}N", s["n_parsed"])
            m(f"{M}{B}ParseErr", s["n_parse_errors"])
            m(f"{M}{B}Missing", s["n_missing"])
        p = P[bench]
        m(f"{B}OnlySonnet", p["only_sonnet"])
        m(f"{B}OnlyOpus", p["only_opus"])
        m(f"{B}Both", p["both_correct"])
        m(f"{B}Neither", p["neither"])
        m(f"{B}McNemarP", f"{p['mcnemar_p']:.2f}")
        m(f"{B}SameAns", pct(p["identical_answer_sets"] / p["n_common"]))
        m(f"{B}Diff", signed(p["diff_sonnet_minus_opus"]))
        m(f"{B}DiffLo", signed(p["diff_ci95_cluster_bootstrap"][0]))
        m(f"{B}DiffHi", signed(p["diff_ci95_cluster_bootstrap"][1]))
        m(f"{B}Reports", S[bench]["sonnet"]["n_reports"])
    for model, M in (("sonnet", "Sonnet"), ("opus", "Opus")):
        u = U[model]
        m(f"{M}Calls", f"{u['calls']:,}".replace(",", "{,}"))
        m(f"{M}InTokM", f"{u['input_tokens'] / 1e6:.1f}")
        m(f"{M}OutTokK", f"{u['output_tokens'] / 1e3:.0f}")
        m(f"{M}ThinkShare", pct(u["calls_with_thinking"] / u["calls"], 0))
        m(f"{M}MeanThink", f"{u['mean_thinking_tokens']:.0f}")
        m(f"{M}MedianOut", f"{u['median_output_tokens']:.0f}")
        m(f"{M}MedianLatency", f"{u['median_latency_s']:.1f}")
        m(f"{M}ListUSD", f"{u['list_price_usd']:.0f}")
    return "\n".join(out) + "\n"


def main() -> None:
    S = {b: {m: summarize(b, m) for m in MODELS} for b in ("malware", "intel")}
    J = {b: {m: load_judged(b, m) for m in MODELS} for b in ("malware", "intel")}
    P = {b: paired(b, S[b]["sonnet"], S[b]["opus"], J[b]["sonnet"], J[b]["opus"]) for b in S}
    E = {b: {m: error_patterns(b, J[b][m]) for m in MODELS} for b in J}
    U = json.loads((FINAL / "usage_summary.json").read_text())
    write("macros.tex", macros(S, P, U, E))
    write("tab_errors.tex", table_errors(E))
    write("tab_overall.tex", table_overall(S))
    write("tab_malware_compare.tex", table_malware_compare(S))
    write("tab_intel_compare.tex", table_intel_compare(S))
    write("tab_topic.tex", table_topic(S))
    write("tab_family_difficulty.tex", table_family_difficulty(S))
    write("tab_source.tex", table_source(S))
    public = {b: {m: {k: v for k, v in s.items() if not k.startswith("_")} for m, s in S[b].items()} for b in S}
    summary = {"results": public, "paired_sonnet_vs_opus": P, "error_patterns": E}
    (FINAL / "summary.json").write_text(json.dumps(summary, indent=2))
    for b in S:
        for m in MODELS:
            s = S[b][m]
            print(f"{b:8s} {m:7s} acc {pct(s['accuracy'])} {ci(s)} jacc {s['mean_jaccard']:.3f} "
                  f"n={s['n_parsed']} parse_err={s['n_parse_errors']} missing={s['n_missing']}")
        print(f"{b:8s} paired: {P[b]}")
    print("error patterns:", json.dumps(E, indent=1))


if __name__ == "__main__":
    main()

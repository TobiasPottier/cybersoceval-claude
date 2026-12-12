"""Compute summary statistics and LaTeX tables from the final judge_responses.json files.

Usage: python analysis/compute_stats.py
Reads  results/final/{malware,intel}_{sonnet,opus}/judge_responses.json
       results/final/usage_summary.json
Writes results/final/summary.json, paper/generated/*.tex
"""

import json
import math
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
Z95 = 1.959964


def wilson(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + Z95**2 / n
    centre = (p + Z95**2 / (2 * n)) / denom
    half = Z95 * math.sqrt(p * (1 - p) / n + Z95**2 / (4 * n**2)) / denom
    return (centre - half, centre + half)


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return min(1.0, 2 * tail)


def two_prop_z(k1: int, n1: int, k2: int, n2: int) -> float:
    p1, p2, p = k1 / n1, k2 / n2, (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    z = (p1 - p2) / se
    return math.erfc(abs(z) / math.sqrt(2))  # two-sided p-value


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
    parsed = [r for r in judged.values() if r["answered_correctly"] in ("true", "false")]
    k_correct = sum(1 for r in parsed if r["answered_correctly"] == "true")
    n_parsed = len(parsed)
    jacc = sum(float(r["score"]) for r in parsed) / n_parsed
    lo, hi = wilson(k_correct, n_parsed)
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
        "n_judged": len(judged),
        "n_parsed": n_parsed,
        "n_parse_errors": len(judged) - n_parsed,
        "n_missing": len(keys) - len(judged),
        "correct": k_correct,
        "accuracy": k_correct / n_parsed,
        "accuracy_ci95": [lo, hi],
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

    def answers(r):
        import re
        m = re.findall(r'"correct_answers"\s*:\s*\[([^\]]*)\]', r.get("model_response", ""))
        return tuple(sorted(set(re.findall(r"[A-J]", m[-1])))) if m else None

    common = [k for k in ja if k in jb]
    same = sum(answers(ja[k]) is not None and answers(ja[k]) == answers(jb[k]) for k in common)
    return {
        "both_correct": both,
        "only_sonnet": only_a,
        "only_opus": only_b,
        "neither": neither,
        "mcnemar_p": mcnemar_exact(only_a, only_b),
        "identical_answer_sets": same,
        "n_common": len(common),
    }


def pct(x: float, d: int = 1) -> str:
    return f"{100 * x:.{d}f}"


def ci(s: dict) -> str:
    lo, hi = s["accuracy_ci95"]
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


def macros(S: dict, P: dict, U: dict, Z: dict) -> str:
    out = []

    def m(name, val):
        out.append(f"\\newcommand{{\\{name}}}{{{val}}}")

    for bench, B in (("malware", "Mal"), ("intel", "Ti")):
        for model, M in (("sonnet", "Sonnet"), ("opus", "Opus")):
            s = S[bench][model]
            m(f"{M}{B}Acc", pct(s["accuracy"]))
            m(f"{M}{B}AccAll", pct(s["accuracy_all_items"]))
            m(f"{M}{B}Lo", pct(s["accuracy_ci95"][0]))
            m(f"{M}{B}Hi", pct(s["accuracy_ci95"][1]))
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
        m(f"{M}VsClaudeThreeSevenP", f"{Z[model]:.3f}")
    return "\n".join(out) + "\n"


def main() -> None:
    S = {b: {m: summarize(b, m) for m in MODELS} for b in ("malware", "intel")}
    J = {b: {m: load_judged(b, m) for m in MODELS} for b in ("malware", "intel")}
    P = {b: paired(b, S[b]["sonnet"], S[b]["opus"], J[b]["sonnet"], J[b]["opus"]) for b in S}
    U = json.loads((FINAL / "usage_summary.json").read_text())
    c37 = ref.MALWARE_FULL["claude-3-7-sonnet"]
    Z = {
        m: two_prop_z(S["malware"][m]["correct"], S["malware"][m]["n_parsed"], round(c37["acc"] / 100 * c37["n"]), c37["n"])
        for m in MODELS
    }
    write("macros.tex", macros(S, P, U, Z))
    write("tab_overall.tex", table_overall(S))
    write("tab_malware_compare.tex", table_malware_compare(S))
    write("tab_intel_compare.tex", table_intel_compare(S))
    write("tab_topic.tex", table_topic(S))
    write("tab_family_difficulty.tex", table_family_difficulty(S))
    write("tab_source.tex", table_source(S))
    public = {b: {m: {k: v for k, v in s.items() if not k.startswith("_")} for m, s in S[b].items()} for b in S}
    summary = {"results": public, "paired_sonnet_vs_opus": P, "malware_vs_claude37_full_pvalue": Z}
    (FINAL / "summary.json").write_text(json.dumps(summary, indent=2))
    for b in S:
        for m in MODELS:
            s = S[b][m]
            print(f"{b:8s} {m:7s} acc {pct(s['accuracy'])} {ci(s)} jacc {s['mean_jaccard']:.3f} "
                  f"n={s['n_parsed']} parse_err={s['n_parse_errors']} missing={s['n_missing']}")
        print(f"{b:8s} paired: {P[b]}")
    print("p vs claude-3.7 (full):", Z)


if __name__ == "__main__":
    main()

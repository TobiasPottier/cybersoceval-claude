# CyberSOCEval on Claude Sonnet 5.5 and Opus 5.5

This repository replicates Meta and CrowdStrike's [CyberSOCEval](https://arxiv.org/abs/2509.20166) benchmark on two current Claude models, using Meta's original prompts and scoring code without changes. The models were called through the Claude Code CLI on a Claude subscription, so no API key was needed.

**Paper:** [`paper/main.pdf`](paper/main.pdf), with LaTeX source in `paper/`.

## Results

Each model answered all 1,197 questions once, at default settings. "Exact" is the share of questions where the model picked exactly the right set of options; "Jaccard" gives partial credit for overlapping answers.

| Model | Malware Analysis (truncated reports) | Threat Intel Reasoning (text input) |
|---|---|---|
| Claude Sonnet 5.5 | 28.3% exact (95% CI 24.9–32.0), Jaccard 0.558, n=608 | 59.8% exact (55.8–63.7), Jaccard 0.749, n=587 |
| Claude Opus 5.5 | 28.0% exact (24.5–31.7), Jaccard 0.559, n=608 | 59.9% exact (55.9–63.7), Jaccard 0.748, n=588 |

For comparison, the best model in the original study was Claude 3.7 Sonnet. It scored 33.5% on Malware Analysis with full reports (about 31% with truncated reports) and about 59% on Threat Intel Reasoning with text input.

Sonnet 5.5 and Opus 5.5 are statistically indistinguishable (McNemar p = 0.86 and 1.00), and they gave identical answer sets on 84% and 91% of questions. The paper covers the full comparison, per-topic and per-source breakdowns, and the caveats.

## Layout

| Path | Contents |
|---|---|
| `harness/claude_code.py`, `harness/claude_code_cli.py` | `CLAUDE_CODE` provider for Meta's benchmark runner. It runs `claude -p` with no tools, a neutral system prompt and isolated settings; caches answers so runs can resume; and pauses when subscription usage reaches its limit. |
| `harness/llm.py.patch` | Four-line patch that registers the provider in Meta's `benchmark/llm.py` |
| `setup.sh` | Fetches PurpleLlama and the CrowdStrike data at the pinned commits, installs the harness, creates a venv and downloads the threat-intel reports |
| `run.sh` | `./run.sh <malware\|intel> <model[@effort]> [num_questions]` |
| `summarize.py` | Prints scores and usage for finished runs |
| `tests/` | Unit tests for the harness (`.venv/bin/python -m pytest tests`) |
| `results/final/` | Per-question judgements (`judge_responses.json`), Meta's `stats.json`, `summary.json`, and aggregate `usage_summary.json` |
| `analysis/` | Code that generates the paper's numbers and tables, plus the reference values transcribed from the original paper |
| `paper/` | LaTeX source and the compiled PDF |

## Reproduce

Requirements: macOS or Linux, `git`, Python 3.12, poppler (`pdftoppm`), and the [Claude Code](https://docs.anthropic.com/en/docs/claude-code) CLI logged in to a Claude subscription.

```bash
./setup.sh                                   # fetch upstream code and data, install the harness
caffeinate -i ./run.sh malware sonnet        # 609 questions (use any keep-awake tool off macOS)
caffeinate -i ./run.sh intel sonnet          # 588 questions
.venv/bin/python summarize.py
cd analysis && ../.venv/bin/python compute_stats.py   # regenerate the paper tables
```

Runs resume from `results/cache/` if they are interrupted. When the 5-hour usage window reaches 95%, or the weekly window reaches 90%, the harness pauses until the window resets (thresholds set by `CSE_PAUSE_5H` and `CSE_PAUSE_7D`).

## Not included, and why

- **Benchmark source data:** the CrowdStrike reports (CC BY-ND 4.0), the Hybrid Analysis sandbox reports (CC BY-SA 4.0) and the CISA, IC3 and NSA advisories. `setup.sh` fetches them from their original sources.
- **Full prompts (`responses.json`) and the response cache:** the prompts embed the licensed report contents. They can be regenerated exactly from the pinned upstream code and data.
- **Raw per-call usage log and run logs:** these hold account usage over time and local file paths. Aggregate figures are in `results/final/usage_summary.json`.
- **PurpleLlama itself:** it is MIT-licensed, but fetching it at a pinned commit keeps this repository small.

See [`NOTICE.md`](NOTICE.md) for attribution.

## Citation

If you use this, please cite the original benchmark:

> Deason et al. (2025). *CyberSOCEval: Benchmarking LLMs Capabilities for Malware Analysis and Threat Intelligence Reasoning.* arXiv:2509.20166.

# Third-party material and attribution

This repository contains original code, results and a paper (MIT, see `LICENSE`).
It builds on, but does not redistribute, the following works:

- **PurpleLlama / CybersecurityBenchmarks** (CyberSecEval 4, including CyberSOCEval),
  Copyright (c) Meta Platforms, Inc. and affiliates, MIT License.
  https://github.com/meta-llama/PurpleLlama (pinned commit `ecde23d7cf4b21946bdcaed73bb3a8c46c6798b9`).
  `harness/llm.py.patch` is a small diff against Meta's `benchmark/llm.py`.
  The files in `results/final/*/judge_responses.json` reproduce the benchmark's questions,
  options and answer keys (from Meta's MIT-licensed datasets) alongside our model outputs.
- **CyberSOCEval benchmark data**, CrowdStrike, https://github.com/CrowdStrike/cybersoceval_data
  (pinned commit `ce7daa5bc7da51559ca97476d2277be02631783e`):
  CrowdStrike reports under CC BY-ND 4.0, Hybrid Analysis sandbox data under CC BY-SA 4.0.
  These files are **not** included; `setup.sh` fetches them from the original source.
  Model responses in `results/final/` may quote short excerpts of these reports; such
  excerpts remain under their original licences and are attributed to CrowdStrike / Hybrid Analysis.
- **CISA, FBI IC3 and NSA advisories** used by the Threat Intelligence benchmark are downloaded
  at setup time from the URLs listed in Meta's dataset; they are not included here.
- **Deason et al. (2025)**, "CyberSOCEval: Benchmarking LLMs Capabilities for Malware Analysis and
  Threat Intelligence Reasoning", arXiv:2509.20166. Reference numbers in
  `analysis/paper_reference.py` are transcribed from its figures, with attribution.

Model outputs were generated with Anthropic's Claude models via Claude Code.

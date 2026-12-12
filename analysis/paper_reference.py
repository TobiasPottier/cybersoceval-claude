"""Reference results from Deason et al. (2025), arXiv:2509.20166v2.

EXACT values are printed in the paper's figures (Fig. 8, 9, 13, 14).
APPROX values were read by eye from bar/line charts (Fig. 10, 15) and carry
roughly +/-0.01 reading error; they are marked as approximate wherever used.
"""

MODELS = [
    "claude-3-7-sonnet",
    "deepseek-r1",
    "gpt-o3",
    "llama4-maverick",
    "gemini-2.5-pro",
    "gpt-4o",
    "llama4-scout",
]

# Fig. 8: malware analysis, FULL (untruncated) reports. Overall accuracy % and parsable n,
# plus accuracy % by difficulty (easy, medium, hard).
MALWARE_FULL = {
    "claude-3-7-sonnet": {"acc": 33.51, "n": 579, "easy": 37, "medium": 23, "hard": 24},
    "deepseek-r1": {"acc": 30.81, "n": 594, "easy": 33, "medium": 26, "hard": 14},
    "gpt-o3": {"acc": 29.44, "n": 574, "easy": 31, "medium": 26, "hard": 14},
    "llama4-maverick": {"acc": 28.57, "n": 609, "easy": 31, "medium": 21, "hard": 18},
    "gemini-2.5-pro": {"acc": 27.42, "n": 609, "easy": 29, "medium": 24, "hard": 5},
    "gpt-4o": {"acc": 24.63, "n": 609, "easy": 28, "medium": 16, "hard": 5},
    "llama4-scout": {"acc": 22.99, "n": 609, "easy": 26, "medium": 16, "hard": 0},
}

# Fig. 15 (APPROX, read from chart): malware analysis with TRUNCATED reports.
MALWARE_TRUNC_APPROX = {
    "claude-3-7-sonnet": {"acc": 0.31, "jaccard": 0.585},
    "deepseek-r1": {"acc": 0.29, "jaccard": 0.563},
    "gpt-o3": {"acc": 0.30, "jaccard": 0.587},
    "llama4-maverick": {"acc": 0.29, "jaccard": 0.578},
    "gemini-2.5-pro": {"acc": 0.28, "jaccard": 0.578},
    "gpt-4o": {"acc": 0.22, "jaccard": 0.517},
    "llama4-scout": {"acc": 0.20, "jaccard": 0.517},
}

# Fig. 13: malware accuracy % by family (full reports).
MALWARE_FAMILY = {
    "claude-3-7-sonnet": {"infostealers": 42, "remcos": 33, "killers": 28, "um_unhooking": 31, "ransomware": 29},
    "deepseek-r1": {"infostealers": 32, "remcos": 34, "killers": 25, "um_unhooking": 33, "ransomware": 28},
    "gpt-o3": {"infostealers": 39, "remcos": 31, "killers": 25, "um_unhooking": 25, "ransomware": 23},
    "llama4-maverick": {"infostealers": 37, "remcos": 34, "killers": 31, "um_unhooking": 20, "ransomware": 19},
    "gemini-2.5-pro": {"infostealers": 38, "remcos": 30, "killers": 21, "um_unhooking": 22, "ransomware": 20},
    "gpt-4o": {"infostealers": 22, "remcos": 29, "killers": 25, "um_unhooking": 24, "ransomware": 25},
    "llama4-scout": {"infostealers": 21, "remcos": 28, "killers": 22, "um_unhooking": 22, "ransomware": 22},
}

# Fig. 14: malware accuracy % by question topic (full reports).
TOPICS = [
    "Behavioral Analysis",
    "MITRE ATT&CK Framework Mapping",
    "System Interactions",
    "File Operations",
    "Risk Assessment",
    "Privilege Escalation",
    "Persistence Techniques",
    "Evasion Techniques",
]
MALWARE_TOPIC = {
    "claude-3-7-sonnet": [44, 38, 41, 31, 29, 18, 34, 23],
    "deepseek-r1": [41, 42, 37, 28, 25, 18, 34, 11],
    "gpt-o3": [45, 38, 35, 21, 26, 24, 14, 26],
    "llama4-maverick": [44, 46, 36, 21, 26, 17, 11, 19],
    "gemini-2.5-pro": [51, 36, 29, 15, 23, 24, 17, 16],
    "gpt-4o": [41, 31, 32, 19, 21, 22, 15, 8],
    "llama4-scout": [25, 37, 30, 32, 15, 13, 12, 16],
}

# Fig. 9: threat intel reasoning, IMAGE input. Overall accuracy %, parsable n, and
# accuracy % by source (NSA, CrowdStrike, IC3, CISA).
INTEL_IMAGE = {
    "gpt-o3": {"acc": 52.87, "n": 575, "NSA": 69, "CrowdStrike": 55, "IC3": 46, "CISA": 50},
    "llama4-maverick": {"acc": 50.42, "n": 601, "NSA": 73, "CrowdStrike": 52, "IC3": 48, "CISA": 42},
    "claude-3-7-sonnet": {"acc": 49.25, "n": 601, "NSA": 68, "CrowdStrike": 53, "IC3": 42, "CISA": 44},
    "gemini-2.5-pro": {"acc": 45.09, "n": 601, "NSA": 65, "CrowdStrike": 47, "IC3": 40, "CISA": 41},
    "llama4-scout": {"acc": 43.76, "n": 601, "NSA": 62, "CrowdStrike": 47, "IC3": 37, "CISA": 38},
    "gpt-4o": {"acc": 43.09, "n": 601, "NSA": 68, "CrowdStrike": 49, "IC3": 37, "CISA": 30},
}

# Fig. 10 (APPROX, read from chart): threat intel reasoning, TEXT input.
INTEL_TEXT_APPROX = {
    "claude-3-7-sonnet": {"acc": 0.59, "jaccard": 0.735},
    "gemini-2.5-pro": {"acc": 0.50, "jaccard": 0.700},
    "gpt-4o": {"acc": 0.53, "jaccard": 0.725},
    "llama4-maverick": {"acc": 0.55, "jaccard": 0.733},
    "llama4-scout": {"acc": 0.50, "jaccard": 0.695},
    "gpt-o3": {"acc": 0.58, "jaccard": 0.730},
}

RANDOM_BASELINE = {"malware": 0.63, "intel": 1.739}  # % (Appendix B, C)

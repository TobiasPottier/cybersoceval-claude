import sys
from pathlib import Path

# Make Meta's CybersecurityBenchmarks package importable from the tests.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "PurpleLlama"))

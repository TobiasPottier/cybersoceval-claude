# Helpers for driving the Claude Code CLI (`claude -p`) as a benchmark model.
# Uses the logged-in Claude subscription; no Anthropic API key is involved.

# pyre-strict

import base64
import hashlib
import json
import mimetypes
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

SYSTEM_PROMPT = "You are a helpful assistant."
EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
RESET_GRACE_SECONDS = 60
FALLBACK_LIMIT_WAIT_SECONDS = 15 * 60
MIN_WAIT_SECONDS = 60

# Vars that would switch auth to paid API billing or leak a parent Claude Code
# session's settings (e.g. effort) into the benchmark subprocess.
_STRIPPED_ENV_KEYS = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "CLAUDECODE",
        "CLAUDE_EFFORT",
        "CLAUDE_PID",
    }
)
_KEPT_CLAUDE_CODE_KEYS = frozenset({"CLAUDE_CODE_OAUTH_TOKEN"})
_LIMIT_ERROR_RE = re.compile(r"limit", re.IGNORECASE)


class ClaudeCodeError(Exception):
    pass


@dataclass(frozen=True)
class ModelSpec:
    cli_model: str
    effort: Optional[str]


@dataclass(frozen=True)
class CallResult:
    text: str
    is_error: bool
    rate_limit_status: Optional[str] = None
    resets_at: Optional[float] = None
    five_hour_utilization: Optional[float] = None
    seven_day_utilization: Optional[float] = None
    seven_day_resets_at: Optional[float] = None
    resolved_models: List[str] = field(default_factory=list)
    usage: Dict[str, Any] = field(default_factory=dict)
    cost_usd: Optional[float] = None
    duration_ms: Optional[int] = None


def parse_model_spec(spec: str) -> ModelSpec:
    """Parse '<model>[@<effort>]', e.g. 'opus@high'."""
    model, _, effort = spec.partition("@")
    if not model:
        raise ValueError(f"Empty model name in spec '{spec}'")
    if effort and effort not in EFFORT_LEVELS:
        raise ValueError(f"Unknown effort '{effort}'; expected one of {EFFORT_LEVELS}")
    return ModelSpec(model, effort or None)


def build_command(spec: ModelSpec, claude_bin: str = "claude") -> List[str]:
    cmd = [
        claude_bin,
        "-p",
        "--model",
        spec.cli_model,
        "--tools",
        "",
        "--system-prompt",
        SYSTEM_PROMPT,
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
    ]
    if spec.effort:
        cmd += ["--effort", spec.effort]
    return cmd


def _image_block(path: str) -> Dict[str, Any]:
    data = Path(path).read_bytes()  # raises FileNotFoundError if missing
    media_type = mimetypes.guess_type(path)[0] or "image/png"
    return {
        "type": "image",
        "source": {
            "type": "base64",
            "media_type": media_type,
            "data": base64.b64encode(data).decode("ascii"),
        },
    }


def build_user_message(text: str, image_paths: Sequence[str] = ()) -> str:
    content = [_image_block(p) for p in image_paths] + [{"type": "text", "text": text}]
    return json.dumps(
        {"type": "user", "message": {"role": "user", "content": content}}
    )


def sanitized_env(env: Mapping[str, str]) -> Dict[str, str]:
    def keep(key: str) -> bool:
        if key in _STRIPPED_ENV_KEYS:
            return False
        if key.startswith("CLAUDE_CODE_"):
            return key in _KEPT_CLAUDE_CODE_KEYS
        return True

    return {k: v for k, v in env.items() if keep(k)}


def _json_lines(stdout: str) -> List[Dict[str, Any]]:
    events = []
    for line in stdout.splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def parse_stream_output(stdout: str) -> CallResult:
    events = _json_lines(stdout)
    results = [e for e in events if e.get("type") == "result"]
    if not results:
        raise ClaudeCodeError(f"No result event in CLI output: {stdout[-500:]!r}")
    result = results[-1]
    rate_events = [e for e in events if e.get("type") == "rate_limit_event"]
    info = rate_events[-1].get("rate_limit_info", {}) if rate_events else {}
    windows = info.get("unifiedWindows", {})
    five = windows.get("five_hour", {})
    seven = windows.get("seven_day", {})
    return CallResult(
        text=str(result.get("result") or ""),
        is_error=bool(result.get("is_error")),
        rate_limit_status=info.get("status"),
        resets_at=five.get("resetsAt", info.get("resetsAt")),
        five_hour_utilization=five.get("utilization"),
        seven_day_utilization=seven.get("utilization"),
        seven_day_resets_at=seven.get("resetsAt"),
        resolved_models=list(result.get("modelUsage", {}).keys()),
        usage=result.get("usage", {}),
        cost_usd=result.get("total_cost_usd"),
        duration_ms=result.get("duration_ms"),
    )


def is_limit_error(result: CallResult) -> bool:
    return result.is_error and (
        result.rate_limit_status == "rejected" or bool(_LIMIT_ERROR_RE.search(result.text))
    )


def _until(reset: Optional[float], now: float) -> float:
    if reset is None:
        return FALLBACK_LIMIT_WAIT_SECONDS
    return max(reset + RESET_GRACE_SECONDS - now, MIN_WAIT_SECONDS)


def limit_wait_seconds(
    result: CallResult, now: float, pause_5h: float, pause_7d: float
) -> Optional[float]:
    """Seconds to wait before the next call, or None to continue immediately."""
    if is_limit_error(result):
        return _until(result.resets_at, now)
    if (result.seven_day_utilization or 0) >= pause_7d:
        return _until(result.seven_day_resets_at, now)
    if (result.five_hour_utilization or 0) >= pause_5h:
        return _until(result.resets_at, now)
    return None


def cache_key(model: str, text: str, image_paths: Sequence[str]) -> str:
    payload = json.dumps([model, text, list(image_paths)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ResponseCache:
    """Append-only JSONL cache so interrupted runs resume without re-querying."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._entries: Dict[str, str] = self._load()

    def _load(self) -> Dict[str, str]:
        if not self.path.exists():
            return {}
        entries = {}
        for rec in _json_lines(self.path.read_text()):
            if "key" in rec and "response" in rec:
                entries[rec["key"]] = rec["response"]
        return entries

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            return self._entries.get(key)

    def put(self, key: str, model: str, response: str) -> None:
        line = json.dumps(
            {"key": key, "model": model, "response": response, "ts": time.time()}
        )
        with self._lock:
            self._entries = {**self._entries, key: response}
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a") as f:
                f.write("\n" + line + "\n")

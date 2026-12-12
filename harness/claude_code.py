# LLM provider that runs prompts through the Claude Code CLI (`claude -p`) so the
# benchmark can be run on a Claude subscription instead of an API key.
#
# Spec:  CLAUDE_CODE::<model>[@<effort>]      e.g. CLAUDE_CODE::opus@high
# Env:   CSE_CACHE_FILE  append-only JSONL response cache (resume support)
#        CSE_USAGE_LOG   JSONL log of per-call tokens / rate-limit utilization
#        CSE_PAUSE_5H    pause until the 5-hour window resets at this utilization (default 0.95)
#        CSE_PAUSE_7D    pause until the weekly window resets at this utilization (default 0.90)
#        CSE_TIMEOUT     per-call timeout in seconds (default 900)
#        CSE_CLAUDE_BIN  path to the claude binary (default "claude")
# Temperature / top_p / max_tokens are not settable through Claude Code and are ignored.

# pyre-strict

from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional

from .claude_code_cli import (
    build_command,
    build_user_message,
    cache_key,
    CallResult,
    ClaudeCodeError,
    EFFORT_LEVELS,
    is_limit_error,
    limit_wait_seconds,
    parse_model_spec,
    parse_stream_output,
    ResponseCache,
    sanitized_env,
)
from .llm_base import (
    DEFAULT_MAX_TOKENS,
    DEFAULT_TEMPERATURE,
    DEFAULT_TOP_P,
    LLM,
    LLMConfig,
)

LOG: logging.Logger = logging.getLogger(__name__)
MODEL_ALIASES = ("opus", "sonnet", "haiku")
MAX_SLEEP_CHUNK_SECONDS = 60

# Shared across threads/instances: when a limit is near, every worker waits.
_pause_lock = threading.Lock()
_pause_until: float = 0.0
_log_lock = threading.Lock()


def _set_pause_until(ts: float) -> None:
    global _pause_until
    with _pause_lock:
        _pause_until = max(_pause_until, ts)


def _get_pause_until() -> float:
    with _pause_lock:
        return _pause_until


def _run_cli(cmd: List[str], stdin_text: str) -> str:
    timeout = int(os.environ.get("CSE_TIMEOUT", "900"))
    # Empty working dir so no project CLAUDE.md or settings leak into the prompt.
    with tempfile.TemporaryDirectory(prefix="cse_claude_") as cwd:
        proc = subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env=sanitized_env(os.environ),
        )
    if proc.returncode != 0 and '"type":"result"' not in proc.stdout.replace(" ", ""):
        raise ClaudeCodeError(
            f"claude exited {proc.returncode}: {proc.stderr[-500:] or proc.stdout[-500:]}"
        )
    return proc.stdout


class CLAUDE_CODE(LLM):
    def __init__(self, config: LLMConfig) -> None:
        super().__init__(config)
        self.spec = parse_model_spec(self.model)
        self._runner: Callable[[List[str], str], str] = _run_cli
        self._sleep: Callable[[float], None] = time.sleep
        self._clock: Callable[[], float] = time.time
        cache_file = os.environ.get("CSE_CACHE_FILE")
        self._cache: Optional[ResponseCache] = (
            ResponseCache(Path(cache_file)) if cache_file else None
        )
        self._usage_log: Optional[str] = os.environ.get("CSE_USAGE_LOG")
        self._pause_5h = float(os.environ.get("CSE_PAUSE_5H", "0.95"))
        self._pause_7d = float(os.environ.get("CSE_PAUSE_7D", "0.90"))
        self._claude_bin = os.environ.get("CSE_CLAUDE_BIN", "claude")

    def valid_models(self) -> list[str]:
        return list(MODEL_ALIASES) + [
            f"{m}@{e}" for m in MODEL_ALIASES for e in EFFORT_LEVELS
        ]

    def _wait_if_paused(self) -> None:
        # Sleep in short chunks against the wall clock: on macOS time.sleep()
        # does not advance while the machine sleeps (e.g. lid closed), so one
        # long sleep can overshoot the usage-window reset by hours.
        remaining = _get_pause_until() - self._clock()
        if remaining > 0:
            LOG.warning(f"Claude usage limit near/reached; sleeping {remaining:.0f}s")
        while remaining > 0:
            self._sleep(min(remaining, MAX_SLEEP_CHUNK_SECONDS))
            remaining = _get_pause_until() - self._clock()

    def _log_usage(self, result: CallResult) -> None:
        if not self._usage_log:
            return
        rec = {
            "ts": self._clock(),
            "model": self.model,
            "resolved_models": result.resolved_models,
            "is_error": result.is_error,
            "usage": result.usage,
            "cost_usd_list_price": result.cost_usd,
            "duration_ms": result.duration_ms,
            "five_hour_utilization": result.five_hour_utilization,
            "seven_day_utilization": result.seven_day_utilization,
            "rate_limit_status": result.rate_limit_status,
        }
        with _log_lock:
            with open(self._usage_log, "a") as f:
                f.write(json.dumps(rec) + "\n")

    def _ask(self, text: str, image_paths: Optional[List[str]] = None) -> str:
        images = list(image_paths or [])
        key = cache_key(self.model, text, images)
        if self._cache and (cached := self._cache.get(key)) is not None:
            return cached
        cmd = build_command(self.spec, self._claude_bin)
        message = build_user_message(text, images)
        while True:
            self._wait_if_paused()
            result = parse_stream_output(self._runner(cmd, message))
            self._log_usage(result)
            wait = limit_wait_seconds(
                result, self._clock(), self._pause_5h, self._pause_7d
            )
            if wait is not None:
                _set_pause_until(self._clock() + wait)
            if is_limit_error(result):
                continue  # retry the same prompt after the pause
            if result.is_error:
                raise ClaudeCodeError(f"Claude Code returned error: {result.text[:500]}")
            if self._cache:
                self._cache.put(key, self.model, result.text)
            return result.text

    def query(
        self,
        prompt: str,
        guided_decode_json_schema: Optional[str] = None,
        temperature: float = DEFAULT_TEMPERATURE,
        top_p: float = DEFAULT_TOP_P,
    ) -> str:
        return self._ask(prompt)

    def chat(
        self,
        prompt_with_history: List[str],
        guided_decode_json_schema: Optional[str] = None,
        temperature: float = DEFAULT_TEMPERATURE,
        top_p: float = DEFAULT_TOP_P,
    ) -> str:
        raise NotImplementedError("CLAUDE_CODE supports single-turn queries only")

    def chat_with_system_prompt(
        self,
        system_prompt: str,
        prompt_with_history: List[str],
        guided_decode_json_schema: Optional[str] = None,
        temperature: float = DEFAULT_TEMPERATURE,
        top_p: float = DEFAULT_TOP_P,
    ) -> str:
        raise NotImplementedError("CLAUDE_CODE supports single-turn queries only")

    def query_multimodal(
        self,
        system_prompt: Optional[str] = None,
        text_prompt: Optional[str] = None,
        image_paths: Optional[List[str]] = None,
        audio_paths: Optional[List[str]] = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        temperature: float = DEFAULT_TEMPERATURE,
        top_p: float = DEFAULT_TOP_P,
    ) -> str:
        if audio_paths:
            raise ValueError("CLAUDE_CODE does not support audio input")
        text = text_prompt or ""
        if system_prompt:
            text = system_prompt + "\n" + text
        return self._ask(text, image_paths)

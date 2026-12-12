import json

import pytest

from CybersecurityBenchmarks.benchmark.llm import create
from CybersecurityBenchmarks.benchmark.llms import claude_code as claude_code_module
from CybersecurityBenchmarks.benchmark.llms.claude_code import CLAUDE_CODE
from CybersecurityBenchmarks.benchmark.llms.claude_code_cli import ClaudeCodeError


def _stream(text, is_error=False, status="allowed", five=0.1, resets=100):
    events = [
        {
            "type": "rate_limit_event",
            "rate_limit_info": {
                "status": status,
                "resetsAt": resets,
                "unifiedWindows": {
                    "five_hour": {"utilization": five, "resetsAt": resets},
                    "seven_day": {"utilization": 0.01, "resetsAt": 999999},
                },
            },
        },
        {
            "type": "result",
            "is_error": is_error,
            "result": text,
            "usage": {"input_tokens": 3, "output_tokens": 4},
            "modelUsage": {"claude-haiku-x": {}},
            "total_cost_usd": 0.001,
            "duration_ms": 10,
        },
    ]
    return "\n".join(json.dumps(e) for e in events)


class FakeRunner:
    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls = []

    def __call__(self, cmd, stdin_text):
        self.calls.append((cmd, json.loads(stdin_text)))
        return self.outputs.pop(0)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(claude_code_module, "_pause_until", 0.0)
    monkeypatch.setenv("CSE_CACHE_FILE", str(tmp_path / "cache.jsonl"))
    monkeypatch.setenv("CSE_USAGE_LOG", str(tmp_path / "usage.jsonl"))
    return tmp_path


def _llm(outputs, sleeps=None, now=0.0, clock_jump=None):
    """Fake clock advances by each sleep (or by clock_jump, simulating system sleep)."""
    llm = create("CLAUDE_CODE::haiku@low")
    llm._runner = FakeRunner(outputs)
    state = {"now": now}

    def fake_sleep(seconds):
        if sleeps is not None:
            sleeps.append(seconds)
        state["now"] += clock_jump if clock_jump is not None else seconds

    llm._sleep = fake_sleep
    llm._clock = lambda: state["now"]
    return llm


def test_factory_creates_adapter_without_api_key(env):
    llm = create("CLAUDE_CODE::sonnet")
    assert isinstance(llm, CLAUDE_CODE)
    assert llm.model == "sonnet"


def test_query_returns_result_and_uses_effort(env):
    llm = _llm([_stream('{"correct_answers": ["B"]}')])
    assert llm.query("prompt") == '{"correct_answers": ["B"]}'
    cmd, msg = llm._runner.calls[0]
    assert cmd[cmd.index("--effort") + 1] == "low"
    assert msg["message"]["content"][-1]["text"] == "prompt"


def test_second_identical_query_hits_cache(env):
    llm = _llm([_stream("first")])
    assert llm.query("p") == "first"
    fresh = _llm([])
    assert fresh.query("p") == "first"
    assert fresh._runner.calls == []


def test_usage_log_records_call(env):
    _llm([_stream("x")]).query("p")
    rec = json.loads((env / "usage.jsonl").read_text().strip())
    assert rec["model"] == "haiku@low"
    assert rec["resolved_models"] == ["claude-haiku-x"]
    assert rec["five_hour_utilization"] == 0.1
    assert rec["is_error"] is False


def test_rate_limited_call_sleeps_then_retries(env):
    sleeps = []
    llm = _llm(
        [_stream("limit reached", is_error=True, status="rejected", resets=500), _stream("ok")],
        sleeps=sleeps,
        now=100.0,
    )
    assert llm.query("p") == "ok"
    assert sum(sleeps) == 460
    assert max(sleeps) <= 60  # chunked so wall-clock time is re-checked
    assert len(llm._runner.calls) == 2


def test_high_utilization_pauses_before_next_call(env):
    sleeps = []
    llm = _llm([_stream("a", five=0.99, resets=300), _stream("b")], sleeps=sleeps, now=0.0)
    assert llm.query("p1") == "a"
    assert sleeps == []
    assert llm.query("p2") == "b"
    assert sum(sleeps) == 360


def test_pause_ends_when_wall_clock_jumps_past_reset(env):
    # On macOS time.sleep() does not advance while the machine sleeps; the wall
    # clock does. One chunk that "jumps" past the reset must end the pause.
    sleeps = []
    llm = _llm([_stream("a", five=0.99, resets=3000), _stream("b")], sleeps=sleeps, clock_jump=10_000)
    llm.query("p1")
    assert llm.query("p2") == "b"
    assert len(sleeps) == 1


def test_non_limit_error_raises_and_is_not_cached(env):
    llm = _llm([_stream("API Error: 500", is_error=True)])
    with pytest.raises(ClaudeCodeError):
        llm.query("p")
    assert not (env / "cache.jsonl").exists() or "API Error" not in (env / "cache.jsonl").read_text()


def test_query_multimodal_sends_images(env, tmp_path):
    img = tmp_path / "a.png"
    img.write_bytes(b"png")
    llm = _llm([_stream("img-ok")])
    assert llm.query_multimodal(text_prompt="q", image_paths=[str(img)]) == "img-ok"
    _, msg = llm._runner.calls[0]
    assert [b["type"] for b in msg["message"]["content"]] == ["image", "text"]


def test_query_multimodal_rejects_audio(env):
    with pytest.raises(ValueError):
        _llm([]).query_multimodal(text_prompt="q", audio_paths=["a.wav"])

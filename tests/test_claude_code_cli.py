import base64
import json

import pytest

from CybersecurityBenchmarks.benchmark.llms.claude_code_cli import (
    build_command,
    build_user_message,
    cache_key,
    ClaudeCodeError,
    limit_wait_seconds,
    ModelSpec,
    parse_model_spec,
    parse_stream_output,
    ResponseCache,
    sanitized_env,
)


def _rate_event(status="allowed", five=0.1, seven=0.05, resets=1000, resets7=5000):
    return {
        "type": "rate_limit_event",
        "rate_limit_info": {
            "status": status,
            "resetsAt": resets,
            "unifiedWindows": {
                "five_hour": {"utilization": five, "resetsAt": resets, "status": status},
                "seven_day": {"utilization": seven, "resetsAt": resets7, "status": "allowed"},
            },
        },
    }


def _result_event(text='{"correct_answers": ["A"]}', is_error=False):
    return {
        "type": "result",
        "subtype": "success",
        "is_error": is_error,
        "result": text,
        "usage": {"input_tokens": 5, "output_tokens": 7},
        "modelUsage": {"claude-sonnet-x": {"inputTokens": 5}},
        "total_cost_usd": 0.01,
        "duration_ms": 1234,
    }


def _stream(*events):
    return "\n".join(json.dumps(e) for e in events) + "\n"


# --- parse_model_spec ---------------------------------------------------------


def test_parse_model_spec_plain_alias():
    assert parse_model_spec("sonnet") == ModelSpec("sonnet", None)


def test_parse_model_spec_with_effort():
    assert parse_model_spec("opus@max") == ModelSpec("opus", "max")


def test_parse_model_spec_rejects_unknown_effort():
    with pytest.raises(ValueError):
        parse_model_spec("opus@turbo")


def test_parse_model_spec_rejects_empty_model():
    with pytest.raises(ValueError):
        parse_model_spec("@high")


# --- build_command ------------------------------------------------------------


def test_build_command_isolates_session_and_disables_tools():
    cmd = build_command(ModelSpec("haiku", None))
    assert cmd[0] == "claude" and "-p" in cmd
    assert cmd[cmd.index("--model") + 1] == "haiku"
    assert cmd[cmd.index("--tools") + 1] == ""
    assert cmd[cmd.index("--setting-sources") + 1] == ""
    for flag in ("--strict-mcp-config", "--no-session-persistence", "--system-prompt"):
        assert flag in cmd
    assert cmd[cmd.index("--input-format") + 1] == "stream-json"
    assert cmd[cmd.index("--output-format") + 1] == "stream-json"
    assert "--effort" not in cmd
    # --bare would disable subscription (OAuth) auth.
    assert "--bare" not in cmd


def test_build_command_passes_effort():
    cmd = build_command(ModelSpec("opus", "high"))
    assert cmd[cmd.index("--effort") + 1] == "high"


# --- build_user_message -------------------------------------------------------


def test_build_user_message_text_only():
    msg = json.loads(build_user_message("hello"))
    assert msg["type"] == "user"
    assert msg["message"]["content"] == [{"type": "text", "text": "hello"}]


def test_build_user_message_images_precede_text(tmp_path):
    img = tmp_path / "p.png"
    img.write_bytes(b"\x89PNGfake")
    msg = json.loads(build_user_message("q", [str(img)]))
    blocks = msg["message"]["content"]
    assert blocks[0]["type"] == "image"
    assert blocks[0]["source"]["media_type"] == "image/png"
    assert base64.b64decode(blocks[0]["source"]["data"]) == b"\x89PNGfake"
    assert blocks[-1] == {"type": "text", "text": "q"}


def test_build_user_message_missing_image_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        build_user_message("q", [str(tmp_path / "nope.png")])


# --- sanitized_env ------------------------------------------------------------


def test_sanitized_env_strips_api_keys_and_parent_session_vars():
    env = {
        "PATH": "/bin",
        "HOME": "/h",
        "ANTHROPIC_API_KEY": "sk",
        "ANTHROPIC_AUTH_TOKEN": "t",
        "CLAUDECODE": "1",
        "CLAUDE_EFFORT": "high",
        "CLAUDE_CODE_SESSION_ID": "x",
        "CLAUDE_CODE_OAUTH_TOKEN": "keep-me",
    }
    out = sanitized_env(env)
    assert out == {"PATH": "/bin", "HOME": "/h", "CLAUDE_CODE_OAUTH_TOKEN": "keep-me"}
    assert "ANTHROPIC_API_KEY" in env  # input not mutated


# --- parse_stream_output ------------------------------------------------------


def test_parse_stream_output_success():
    res = parse_stream_output(_stream({"type": "system"}, _rate_event(), _result_event()))
    assert res.text == '{"correct_answers": ["A"]}'
    assert res.is_error is False
    assert res.five_hour_utilization == 0.1
    assert res.seven_day_utilization == 0.05
    assert res.resets_at == 1000
    assert res.seven_day_resets_at == 5000
    assert res.rate_limit_status == "allowed"
    assert res.resolved_models == ["claude-sonnet-x"]
    assert res.cost_usd == 0.01


def test_parse_stream_output_ignores_non_json_lines():
    out = "warning: something\n" + _stream(_result_event())
    assert parse_stream_output(out).text == '{"correct_answers": ["A"]}'


def test_parse_stream_output_without_result_raises():
    with pytest.raises(ClaudeCodeError):
        parse_stream_output(_stream({"type": "system"}))


def test_parse_stream_output_without_rate_event_has_none_fields():
    res = parse_stream_output(_stream(_result_event()))
    assert res.five_hour_utilization is None and res.resets_at is None


# --- limit_wait_seconds -------------------------------------------------------


def _res(events):
    return parse_stream_output(_stream(*events))


def test_no_wait_when_under_thresholds():
    res = _res([_rate_event(five=0.5, seven=0.5), _result_event()])
    assert limit_wait_seconds(res, now=0, pause_5h=0.95, pause_7d=0.9) is None


def test_wait_until_five_hour_reset_when_over_threshold():
    res = _res([_rate_event(five=0.97, resets=1000), _result_event()])
    assert limit_wait_seconds(res, now=400, pause_5h=0.95, pause_7d=0.9) == 600 + 60


def test_wait_until_seven_day_reset_when_weekly_over_threshold():
    res = _res([_rate_event(seven=0.92, resets7=5000), _result_event()])
    assert limit_wait_seconds(res, now=0, pause_5h=0.95, pause_7d=0.9) == 5000 + 60


def test_wait_when_rejected_error():
    res = _res([_rate_event(status="rejected", resets=1000), _result_event("limit", True)])
    assert limit_wait_seconds(res, now=0, pause_5h=0.95, pause_7d=0.9) == 1060


def test_wait_fallback_when_limit_error_has_no_reset_time():
    res = _res([_result_event("Claude usage limit reached", True)])
    assert limit_wait_seconds(res, now=0, pause_5h=0.95, pause_7d=0.9) == 15 * 60


# --- cache --------------------------------------------------------------------


def test_cache_key_depends_on_model_text_and_images():
    k = cache_key("opus", "t", [])
    assert k == cache_key("opus", "t", [])
    assert k != cache_key("sonnet", "t", [])
    assert k != cache_key("opus", "u", [])
    assert k != cache_key("opus", "t", ["a.png"])


def test_response_cache_roundtrip_and_reload(tmp_path):
    path = tmp_path / "c.jsonl"
    cache = ResponseCache(path)
    assert cache.get("k") is None
    cache.put("k", "opus", "resp")
    assert cache.get("k") == "resp"
    assert ResponseCache(path).get("k") == "resp"


def test_response_cache_skips_truncated_trailing_line(tmp_path):
    path = tmp_path / "c.jsonl"
    path.write_text(json.dumps({"key": "a", "response": "r"}) + "\n{\"key\": \"b\", \"resp")
    assert ResponseCache(path).get("a") == "r"

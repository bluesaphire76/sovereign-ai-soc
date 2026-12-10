from __future__ import annotations

from unittest.mock import patch

import pytest
import requests

import platform_health
from ai_provider_abstraction import build_provider_client
from ai_provider_redaction import REDACTION_LOCAL_ONLY
from ai_provider_registry import load_provider_registry, provider_public_dict
from llama_cpp_profiles import (
    INFERENCE_BACKEND_LLAMA_CPP_ROUTER,
    INFERENCE_BACKEND_REMOTE_OPENAI,
    inference_backend,
    llama_cpp_profile_model_family,
    remote_inference_settings,
)
from services.ai_execution.runtime import GatewayModelRuntime


REMOTE_BASE = "http://192.0.2.10:8888"
REMOTE_MODEL = "remote-model-fp8"
SECRET = "test-remote-key-not-real"


@pytest.fixture(autouse=True)
def isolated_remote_config(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_PROVIDER_CONFIG_PATH", str(tmp_path / "ai_providers.json"))
    monkeypatch.setenv("AI_DATA_POLICY_CONFIG_PATH", str(tmp_path / "ai_data_control_policy.json"))
    for name in (
        "AI_PROVIDER_DEFAULT",
        "AI_LLM_PROVIDER",
        "LLAMA_CPP_ENABLED",
        "LLAMA_CPP_API_KEY",
        "LLAMA_CPP_STANDARD_MODEL",
        "AI_INFERENCE_REMOTE_API_KEY",
        "AI_INFERENCE_REMOTE_MODEL_FAMILY",
        "AI_INFERENCE_REMOTE_HEALTH_PATH",
        "AI_INFERENCE_REMOTE_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    key_file = tmp_path / "inference-remote.key"
    key_file.write_text(f"{SECRET}\n", encoding="utf-8")
    monkeypatch.setenv("AI_INFERENCE_BACKEND", INFERENCE_BACKEND_REMOTE_OPENAI)
    monkeypatch.setenv("AI_INFERENCE_REMOTE_BASE_URL", REMOTE_BASE)
    monkeypatch.setenv("AI_INFERENCE_REMOTE_MODEL", REMOTE_MODEL)
    monkeypatch.setenv("AI_INFERENCE_REMOTE_LABEL", "Spark cluster (SGLang)")
    monkeypatch.setenv("AI_INFERENCE_REMOTE_API_KEY_FILE", str(key_file))
    return key_file


class _Response:
    def __init__(self, payload, *, status_code: int = 200, json_error: bool = False):
        self._payload = payload
        self.status_code = status_code
        self._json_error = json_error

    def raise_for_status(self):
        if self.status_code >= 400:
            error = requests.HTTPError(f"HTTP {self.status_code}")
            error.response = self
            raise error

    def json(self):
        if self._json_error:
            raise ValueError("empty body")
        return self._payload


def _fake_remote(calls, *, served_models=(REMOTE_MODEL,), require_key=True):
    def authorized(headers):
        return (headers or {}).get("Authorization") == f"Bearer {SECRET}"

    def fake_get(url, **kwargs):
        headers = kwargs.get("headers")
        calls.append(("GET", url, None, headers))
        if require_key and not authorized(headers):
            return _Response({"error": "Unauthorized"}, status_code=401)
        if url == f"{REMOTE_BASE}/v1/models":
            return _Response({"data": [{"id": name} for name in served_models]})
        if url == f"{REMOTE_BASE}/health":
            return _Response(None, json_error=True)
        raise AssertionError(f"unexpected GET {url}")

    def fake_post(url, **kwargs):
        headers = kwargs.get("headers")
        calls.append(("POST", url, kwargs.get("json"), headers))
        if url != f"{REMOTE_BASE}/v1/chat/completions":
            raise AssertionError(f"unexpected POST {url}")
        if require_key and not authorized(headers):
            return _Response({"error": "Unauthorized"}, status_code=401)
        return _Response(
            {
                "model": kwargs["json"]["model"],
                "choices": [
                    {
                        "message": {"content": "{\"ok\": true}"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 5},
            }
        )

    return fake_get, fake_post


def _client():
    return build_provider_client(load_provider_registry().providers["local_llama_cpp"])


def test_backend_defaults_to_llama_cpp_router(monkeypatch):
    monkeypatch.delenv("AI_INFERENCE_BACKEND", raising=False)
    assert inference_backend() == INFERENCE_BACKEND_LLAMA_CPP_ROUTER

    provider = load_provider_registry().providers["local_llama_cpp"]
    assert provider.display_name == "llama.cpp"
    assert provider.enabled is False
    assert provider.metadata.get("inference_backend") is None


def test_unknown_backend_value_falls_back_to_router(monkeypatch):
    monkeypatch.setenv("AI_INFERENCE_BACKEND", "something-else")
    assert inference_backend() == INFERENCE_BACKEND_LLAMA_CPP_ROUTER


def test_remote_settings_normalize_v1_suffix(monkeypatch):
    monkeypatch.setenv("AI_INFERENCE_REMOTE_BASE_URL", f"{REMOTE_BASE}/v1/")
    settings = remote_inference_settings()
    assert settings.base_url == REMOTE_BASE
    assert settings.api_base_url == f"{REMOTE_BASE}/v1"
    assert settings.configured is True


def test_registry_points_local_provider_at_remote_server():
    provider = load_provider_registry().providers["local_llama_cpp"]

    assert provider.enabled is True
    assert provider.external is False
    assert provider.redaction_mode == REDACTION_LOCAL_ONLY
    assert provider.display_name == "Spark cluster (SGLang)"
    assert provider.base_url == f"{REMOTE_BASE}/v1"
    assert provider.model == REMOTE_MODEL
    assert provider.api_key == SECRET
    assert provider.metadata["inference_backend"] == INFERENCE_BACKEND_REMOTE_OPENAI


def test_explicit_disable_is_respected(monkeypatch):
    monkeypatch.setenv("LLAMA_CPP_ENABLED", "false")
    assert load_provider_registry().providers["local_llama_cpp"].enabled is False


def test_key_file_wins_over_environment_and_env_is_fallback(monkeypatch, isolated_remote_config):
    monkeypatch.setenv("AI_INFERENCE_REMOTE_API_KEY", "env-key")
    assert load_provider_registry().providers["local_llama_cpp"].api_key == SECRET

    isolated_remote_config.unlink()
    assert load_provider_registry().providers["local_llama_cpp"].api_key == "env-key"


def test_public_payload_describes_remote_without_secret():
    provider = load_provider_registry().providers["local_llama_cpp"]
    payload = provider_public_dict(provider, include_api_key_presence=True)

    assert payload["display_name"] == "Spark cluster (SGLang)"
    assert payload["external"] is False
    assert payload["api_key_configured"] is True
    assert payload["runtime"]["inference_backend"] == INFERENCE_BACKEND_REMOTE_OPENAI
    assert payload["runtime"]["remote_model"] == REMOTE_MODEL
    assert payload["runtime"]["remote_base_url"] == REMOTE_BASE
    assert payload["runtime"]["router_base_url"] is None
    assert SECRET not in repr(payload)


def test_remote_model_family_controls_qwen_no_think(monkeypatch):
    assert llama_cpp_profile_model_family("standard") == "generic"
    monkeypatch.setenv("AI_INFERENCE_REMOTE_MODEL_FAMILY", "DeepSeek")
    assert llama_cpp_profile_model_family("standard") == "deepseek"


def test_gateway_standard_is_ready_without_router_actions():
    calls = []
    fake_get, fake_post = _fake_remote(calls)
    client = _client()

    with patch("ai_provider_abstraction.requests.get", side_effect=fake_get), patch(
        "ai_provider_abstraction.requests.post",
        side_effect=fake_post,
    ):
        inspection = client.inspect_profile_state("standard", timeout_seconds=2)
        prewarm = client.prewarm_gateway_standard(timeout_seconds=2)

    assert inspection["state"] == "ready"
    assert inspection["model"] == "ai-soc-standard"
    assert prewarm["state"] == "ready"
    assert prewarm["model"] == "ai-soc-standard"
    assert all(method == "GET" for method, *_ in calls)
    assert all(url == f"{REMOTE_BASE}/v1/models" for _, url, *_ in calls)
    assert all(call[3]["Authorization"] == f"Bearer {SECRET}" for call in calls)


def test_gateway_runtime_becomes_ready_against_remote_server():
    calls = []
    fake_get, fake_post = _fake_remote(calls)
    runtime = GatewayModelRuntime(startup_timeout_seconds=5)

    with patch("ai_provider_abstraction.requests.get", side_effect=fake_get), patch(
        "ai_provider_abstraction.requests.post",
        side_effect=fake_post,
    ):
        runtime._ensure_ready_sync(1)

    assert runtime.ready is True
    assert runtime.status().state == "ready"


def test_missing_upstream_model_keeps_gateway_not_ready():
    calls = []
    fake_get, fake_post = _fake_remote(calls, served_models=("another-model",))
    client = _client()

    with patch("ai_provider_abstraction.requests.get", side_effect=fake_get), patch(
        "ai_provider_abstraction.requests.post",
        side_effect=fake_post,
    ):
        inspection = client.inspect_profile_state("standard", timeout_seconds=2)
        prewarm = client.prewarm_gateway_standard(timeout_seconds=2)

    assert inspection["state"] == "unknown"
    assert inspection["reason"] == "target_unknown"
    assert prewarm["state"] != "ready"
    assert prewarm["reason"] == "standard_profile_not_configured"
    assert not any(method == "POST" for method, *_ in calls)


def test_wrong_key_is_reported_as_unavailable(monkeypatch, isolated_remote_config):
    isolated_remote_config.write_text("wrong-key", encoding="utf-8")
    calls = []
    fake_get, fake_post = _fake_remote(calls)
    client = _client()

    with patch("ai_provider_abstraction.requests.get", side_effect=fake_get), patch(
        "ai_provider_abstraction.requests.post",
        side_effect=fake_post,
    ):
        inspection = client.inspect_profile_state("standard", timeout_seconds=2)

    assert inspection["state"] != "ready"
    assert inspection["reason"] == "router_unavailable"


def test_generate_sends_upstream_model_and_key():
    calls = []
    fake_get, fake_post = _fake_remote(calls)
    client = _client()

    with patch("ai_provider_abstraction.requests.get", side_effect=fake_get), patch(
        "ai_provider_abstraction.requests.post",
        side_effect=fake_post,
    ):
        response = client.generate(
            feature="incident_ai_analysis",
            prompt="Return JSON",
            messages=None,
            context=None,
            options={
                "llm_profile": "standard",
                "response_format": {"type": "json_object"},
                "chat_template_kwargs": {"enable_thinking": False},
                "qwen_no_think_compatibility": True,
                "timeout_seconds": 2,
            },
            data_control={
                "redaction_mode": REDACTION_LOCAL_ONLY,
                "policy_redaction_applied": False,
                "policy_output_character_count": 11,
            },
        )

    post_calls = [call for call in calls if call[0] == "POST"]
    assert len(post_calls) == 1
    _, url, payload, headers = post_calls[0]
    assert url == f"{REMOTE_BASE}/v1/chat/completions"
    assert payload["model"] == REMOTE_MODEL
    assert payload["chat_template_kwargs"] == {"enable_thinking": False}
    # The /no_think suffix is a Qwen workaround and must not reach other families.
    assert "/no_think" not in str(payload["messages"])
    assert headers["Authorization"] == f"Bearer {SECRET}"
    assert response.safe_error is None
    assert response.text == "{\"ok\": true}"
    assert response.model == REMOTE_MODEL
    assert response.profile == "standard"
    assert response.used_external_provider is False
    assert response.diagnostics["profile_load_count"] == 0
    assert response.diagnostics["profile_unload_count"] == 0


def test_remote_health_check_is_safe():
    calls = []
    fake_get, fake_post = _fake_remote(calls)
    client = _client()

    with patch("ai_provider_abstraction.requests.get", side_effect=fake_get):
        health = client.health_check()

    assert health.reachable is True
    assert health.model_available is True
    assert health.details["inference_backend"] == INFERENCE_BACKEND_REMOTE_OPENAI
    assert health.details["server_health"]["status"] == "ok"
    assert health.details["api_key_configured"] is True
    assert SECRET not in repr(health)


def test_remote_health_check_reports_unreachable_server():
    client = _client()

    with patch(
        "ai_provider_abstraction.requests.get",
        side_effect=requests.ConnectionError("refused"),
    ):
        health = client.health_check()

    assert health.reachable is False
    assert health.safe_error == "ConnectionError"


def _patch_health_checks(monkeypatch):
    names = [name for name in dir(platform_health) if name.startswith("check_")]
    for name in names:
        component = name.removeprefix("check_")
        monkeypatch.setattr(
            platform_health,
            name,
            lambda component=component: {"component": component, "status": "OK"},
        )
    monkeypatch.setattr(platform_health, "get_active_users_snapshot", lambda: {})
    monkeypatch.setattr(platform_health, "latest_incident_snapshot", lambda: None)


def test_platform_health_skips_ollama_when_disabled(monkeypatch):
    _patch_health_checks(monkeypatch)
    monkeypatch.setattr(
        platform_health,
        "check_ollama",
        lambda: pytest.fail("Ollama must not be probed when disabled"),
    )
    monkeypatch.setenv("AI_OLLAMA_ENABLED", "false")

    health = platform_health.get_platform_health()

    assert health["status"] == "OK"
    assert "ollama" not in {item["component"] for item in health["components"]}


def test_platform_health_keeps_ollama_by_default(monkeypatch):
    _patch_health_checks(monkeypatch)
    monkeypatch.delenv("AI_OLLAMA_ENABLED", raising=False)

    health = platform_health.get_platform_health()

    assert "ollama" in {item["component"] for item in health["components"]}

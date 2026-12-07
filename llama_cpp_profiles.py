from __future__ import annotations

import os
from dataclasses import dataclass

from ai_model_config import LlmProfile
from ai_model_policy import AiTask


LLAMA_CPP_PROVIDER_KEY = "local_llama_cpp"
LLAMA_CPP_DEFAULT_ROUTER_BASE_URL = "http://127.0.0.1:8081"
LLAMA_CPP_DEFAULT_API_BASE_URL = "http://127.0.0.1:8081/v1"
LLAMA_CPP_DEFAULT_LOCK_PATH = "/tmp/ai-soc-llama-cpp-profile.lock"
LLAMA_CPP_PROFILE_NAMES = ("fast", "standard", "quality")

# Inference backends behind the local generation provider.
# - llama_cpp_router: operator-managed llama.cpp router on this host (default).
# - remote_openai: an already-running OpenAI-compatible inference server on the
#   LAN (for example an SGLang or vLLM GPU cluster). No local model runtime is
#   started or managed; the ai-soc-* profile aliases map to one upstream model.
INFERENCE_BACKEND_LLAMA_CPP_ROUTER = "llama_cpp_router"
INFERENCE_BACKEND_REMOTE_OPENAI = "remote_openai"
INFERENCE_BACKENDS = (
    INFERENCE_BACKEND_LLAMA_CPP_ROUTER,
    INFERENCE_BACKEND_REMOTE_OPENAI,
)
REMOTE_INFERENCE_DEFAULT_LABEL = "Remote inference server"


@dataclass(frozen=True)
class ResolvedLlamaCppProfile:
    profile: str
    model: str
    degraded_from: str | None = None


@dataclass(frozen=True)
class RemoteInferenceSettings:
    base_url: str
    model: str
    label: str
    api_key_file: str | None
    health_path: str

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.model)

    @property
    def api_base_url(self) -> str:
        return f"{self.base_url}/v1" if self.base_url else ""


def _env_str(name: str, default: str) -> str:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip()
    return normalized or default


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env_str(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env_str(name, str(default)))
    except ValueError:
        return default


def inference_backend() -> str:
    value = _env_str(
        "AI_INFERENCE_BACKEND",
        INFERENCE_BACKEND_LLAMA_CPP_ROUTER,
    ).lower()
    return value if value in INFERENCE_BACKENDS else INFERENCE_BACKEND_LLAMA_CPP_ROUTER


def remote_inference_enabled() -> bool:
    return inference_backend() == INFERENCE_BACKEND_REMOTE_OPENAI


def remote_inference_settings() -> RemoteInferenceSettings:
    health_path = _env_str("AI_INFERENCE_REMOTE_HEALTH_PATH", "/health")
    if not health_path.startswith("/"):
        health_path = f"/{health_path}"
    base_url = _env_str("AI_INFERENCE_REMOTE_BASE_URL", "").rstrip("/")
    if base_url.endswith("/v1"):
        base_url = base_url[: -len("/v1")]
    return RemoteInferenceSettings(
        base_url=base_url,
        model=_env_str("AI_INFERENCE_REMOTE_MODEL", ""),
        label=_env_str("AI_INFERENCE_REMOTE_LABEL", REMOTE_INFERENCE_DEFAULT_LABEL),
        api_key_file=_env_str("AI_INFERENCE_REMOTE_API_KEY_FILE", "") or None,
        health_path=health_path,
    )


def remote_inference_api_key() -> str | None:
    """Return the remote inference API key without ever logging it.

    The key file is preferred so the secret stays out of `.env`; the plain
    environment variable is accepted for development only.
    """

    settings = remote_inference_settings()
    if settings.api_key_file:
        try:
            with open(settings.api_key_file, encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError:
            value = ""
        if value:
            return value
    value = _env_str("AI_INFERENCE_REMOTE_API_KEY", "")
    if value.lower() in {"no-key", "none", "null"}:
        return None
    return value or None


def normalize_llama_cpp_profile(value: str | None, default: str = "standard") -> str:
    normalized = str(value or default).lower().strip()
    if normalized == "auto":
        normalized = default
    return normalized if normalized in LLAMA_CPP_PROFILE_NAMES else default


def llama_cpp_profile_models() -> dict[str, str]:
    return {
        "fast": _env_str("LLAMA_CPP_FAST_MODEL", "ai-soc-fast"),
        "standard": _env_str("LLAMA_CPP_STANDARD_MODEL", "ai-soc-standard"),
        "quality": _env_str("LLAMA_CPP_QUALITY_MODEL", "ai-soc-quality"),
    }


def llama_cpp_profile_model_family(profile: str | None) -> str:
    if remote_inference_enabled():
        # One upstream model serves every profile alias.
        return _env_str("AI_INFERENCE_REMOTE_MODEL_FAMILY", "generic").lower()
    normalized = normalize_llama_cpp_profile(profile)
    env_names = {
        "fast": "LLAMA_CPP_FAST_MODEL_FAMILY",
        "standard": "LLAMA_CPP_STANDARD_MODEL_FAMILY",
        "quality": "LLAMA_CPP_QUALITY_MODEL_FAMILY",
    }
    defaults = {
        "fast": "qwen3",
        "standard": "qwen3",
        "quality": "llama",
    }
    return _env_str(env_names[normalized], defaults[normalized]).lower()


def llama_cpp_profile_timeout(profile: str) -> int:
    normalized = normalize_llama_cpp_profile(profile)
    env_names = {
        "fast": "LLAMA_CPP_FAST_TIMEOUT_SECONDS",
        "standard": "LLAMA_CPP_STANDARD_TIMEOUT_SECONDS",
        "quality": "LLAMA_CPP_QUALITY_TIMEOUT_SECONDS",
    }
    defaults = {
        "fast": 15,
        "standard": 30,
        "quality": 60,
    }
    return _env_int(env_names[normalized], defaults[normalized])


def get_llama_cpp_profile(profile: str | None) -> LlmProfile:
    normalized = normalize_llama_cpp_profile(profile)
    models = llama_cpp_profile_models()
    return LlmProfile(
        name=normalized,
        model=models[normalized],
        num_ctx=_env_int("LLAMA_CPP_NUM_CTX", 4096),
        temperature=_env_float("LLAMA_CPP_TEMPERATURE", 0.2),
        timeout_seconds=llama_cpp_profile_timeout(normalized),
        keep_alive="",
    )


def _task_value(task: AiTask | str | None) -> str:
    if isinstance(task, AiTask):
        return task.value
    return str(task or "").lower().strip()


def default_llama_cpp_profile() -> str:
    return normalize_llama_cpp_profile(_env_str("LLM_DEFAULT_PROFILE", "standard"))


def select_llama_cpp_profile(
    *,
    task: AiTask | str | None,
    requested_mode: str | None = None,
    severity: str | None = None,
    user_triggered: bool = False,
) -> str:
    requested = str(requested_mode or "").lower().strip()
    if requested in LLAMA_CPP_PROFILE_NAMES:
        return requested

    task_name = _task_value(task)
    if not task_name:
        return default_llama_cpp_profile()

    fast_tasks = {
        AiTask.CLASSIFICATION.value,
        AiTask.ROUTING.value,
        AiTask.INCIDENT_TRIAGE.value,
        "fallback",
        "provider_test",
        "smoke",
        "worker_triage",
    }
    standard_tasks = {
        AiTask.ACTION_HOW_TO.value,
        AiTask.CASE_ANALYSIS.value,
        AiTask.COMMAND_ROOM.value,
        AiTask.DETECTION_QUALITY.value,
        AiTask.INCIDENT_ANALYSIS.value,
        AiTask.SOC_ASSISTANT.value,
        "case_ai_analysis",
        "detection_quality_how_to_execute",
        "incident_ai_analysis",
        "incident_command_brief",
        "recommended_playbooks",
        "similar_incidents",
    }
    quality_tasks = {
        AiTask.EXECUTIVE_SUMMARY.value,
        AiTask.REMEDIATION.value,
        AiTask.REPORT.value,
        "detailed_remediation",
        "executive_insights",
        "remediation_explanation",
        "report_polish",
        "report_support",
    }

    if task_name in fast_tasks:
        return "fast"
    if task_name in standard_tasks:
        return "standard"
    if task_name in quality_tasks:
        return "quality"

    severity_upper = str(severity or "").upper().strip()
    if user_triggered and severity_upper in {"HIGH", "CRITICAL"}:
        return "quality"

    return default_llama_cpp_profile()


def resolve_llama_cpp_profile(
    preferred_profile: str | None,
    available_model_ids: set[str] | list[str] | tuple[str, ...],
) -> ResolvedLlamaCppProfile:
    preferred = normalize_llama_cpp_profile(preferred_profile)
    models = llama_cpp_profile_models()
    available = {str(model).strip() for model in available_model_ids if str(model).strip()}

    if preferred == "quality":
        candidates = ("quality", "standard", "fast")
    elif preferred == "standard":
        candidates = ("standard", "fast")
    else:
        candidates = ("fast",)

    for profile in candidates:
        model = models[profile]
        if model in available:
            return ResolvedLlamaCppProfile(
                profile=profile,
                model=model,
                degraded_from=preferred if profile != preferred else None,
            )

    fallback_model = models["fast"]
    return ResolvedLlamaCppProfile(
        profile="fast",
        model=fallback_model,
        degraded_from=preferred if preferred != "fast" else None,
    )

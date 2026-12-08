"""Provedores plugáveis de LLM (Gemini, Ollama local ou desativado) via stdlib."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OLLAMA_MODEL = "qwen2.5:7b"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
VALID_PROVIDERS = ("none", "ollama", "gemini")


class LLMProviderError(RuntimeError):
    """Falha de comunicação ou resposta inválida do provedor de LLM."""


class JSONGenerator(Protocol):
    """Contrato mínimo de um gerador estruturado em JSON (fácil de simular em evals)."""

    provider_name: str
    model_name: str

    def generate_json(
        self, system_prompt: str, user_prompt: str, *, timeout_s: float = 15.0
    ) -> dict[str, Any]: ...


@dataclass(frozen=True, slots=True)
class AIConfig:
    """Configuração local do assistente de IA."""

    provider: str = "none"  # none | ollama | gemini
    model: str = ""
    ollama_url: str = DEFAULT_OLLAMA_URL
    gemini_api_key: str = ""

    @property
    def effective_model(self) -> str:
        if self.model:
            return self.model
        if self.provider == "gemini":
            return DEFAULT_GEMINI_MODEL
        if self.provider == "ollama":
            return DEFAULT_OLLAMA_MODEL
        return "rule-based"

    def public_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.effective_model,
            "ollama_url": self.ollama_url,
            "has_gemini_key": bool(self.gemini_api_key),
        }


def ai_config_path(data_dir: Path) -> Path:
    return data_dir / "ai_config.json"


def load_ai_config(data_dir: Path, env: dict[str, str] | None = None) -> AIConfig:
    """Carrega a configuração do disco com possibilidade de override por variáveis de ambiente."""
    environ = os.environ if env is None else env
    stored: dict[str, Any] = {}
    path = ai_config_path(data_dir)
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                stored = raw
        except (OSError, ValueError):
            stored = {}

    env_key = environ.get("GEMINI_API_KEY") or environ.get("DESKGUARD_GEMINI_API_KEY") or ""
    api_key = (env_key or str(stored.get("gemini_api_key") or "")).strip()

    provider = str(
        environ.get("DESKGUARD_AI_PROVIDER")
        or stored.get("provider")
        or ("gemini" if env_key else "none")
    ).strip().lower()
    if provider not in VALID_PROVIDERS:
        provider = "none"

    model = str(environ.get("DESKGUARD_AI_MODEL") or stored.get("model") or "").strip()
    ollama_url = str(
        environ.get("DESKGUARD_OLLAMA_URL") or stored.get("ollama_url") or DEFAULT_OLLAMA_URL
    ).strip().rstrip("/")

    return AIConfig(
        provider=provider,
        model=model,
        ollama_url=ollama_url or DEFAULT_OLLAMA_URL,
        gemini_api_key=api_key,
    )


def save_ai_config(
    data_dir: Path,
    *,
    provider: str,
    model: str = "",
    ollama_url: str = DEFAULT_OLLAMA_URL,
    gemini_api_key: str | None = None,
) -> AIConfig:
    """Persiste a escolha de provedor no diretório local do usuário."""
    clean_provider = provider.strip().lower()
    if clean_provider not in VALID_PROVIDERS:
        raise ValueError(f"Provedor inválido '{provider}'. Use: {', '.join(VALID_PROVIDERS)}.")

    current = load_ai_config(data_dir, env={})
    # Se gemini_api_key vier None, preserva a chave já salva; string vazia limpa a chave.
    effective_key = current.gemini_api_key if gemini_api_key is None else gemini_api_key.strip()

    data_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "provider": clean_provider,
        "model": model.strip()[:80],
        "ollama_url": (ollama_url.strip().rstrip("/") or DEFAULT_OLLAMA_URL)[:200],
        "gemini_api_key": effective_key,
    }
    ai_config_path(data_dir).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return load_ai_config(data_dir)


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Extrai o primeiro objeto JSON válido de uma resposta de modelo."""
    text = (raw_text or "").strip()
    if text.startswith("```"):
        lines = [line for line in text.splitlines() if not line.strip().startswith("```")]
        text = "\n".join(lines).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise LLMProviderError("O modelo não retornou um objeto JSON.")
    try:
        parsed = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise LLMProviderError(f"JSON inválido retornado pelo modelo: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LLMProviderError("A resposta JSON do modelo não é um objeto.")
    return parsed


class OllamaProvider:
    """Cliente HTTP local para Ollama (127.0.0.1:11434) sem dependências externas."""

    provider_name = "ollama"

    def __init__(self, base_url: str = DEFAULT_OLLAMA_URL, model: str = DEFAULT_OLLAMA_MODEL) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model or DEFAULT_OLLAMA_MODEL

    def generate_json(
        self, system_prompt: str, user_prompt: str, *, timeout_s: float = 20.0
    ) -> dict[str, Any]:
        body = json.dumps(
            {
                "model": self.model_name,
                "format": "json",
                "stream": False,
                "options": {"temperature": 0.1},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 - URL configurada pelo operador
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise LLMProviderError(f"Ollama indisponível em {self.base_url}: {exc}") from exc

        content = ((data.get("message") or {}).get("content")) or data.get("response") or ""
        return extract_json_object(str(content))


class GeminiProvider:
    """Cliente REST para a API Google Gemini com resposta forçada em application/json."""

    provider_name = "gemini"

    def __init__(self, api_key: str, model: str = DEFAULT_GEMINI_MODEL) -> None:
        if not api_key:
            raise LLMProviderError("Chave GEMINI_API_KEY não configurada.")
        self.api_key = api_key
        self.model_name = model or DEFAULT_GEMINI_MODEL

    def generate_json(
        self, system_prompt: str, user_prompt: str, *, timeout_s: float = 20.0
    ) -> dict[str, Any]:
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model_name}:generateContent"
        )
        body = json.dumps(
            {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "temperature": 0.1,
                    "responseMimeType": "application/json",
                },
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self.api_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 - endpoint oficial HTTPS Gemini
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            raise LLMProviderError(f"Gemini HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise LLMProviderError(f"Falha ao consultar Gemini: {exc}") from exc

        candidates = data.get("candidates") or []
        parts = (((candidates[0] if candidates else {}).get("content") or {}).get("parts")) or []
        text = "".join(str(part.get("text") or "") for part in parts if isinstance(part, dict))
        return extract_json_object(text)


def build_provider(config: AIConfig) -> JSONGenerator | None:
    if config.provider == "ollama":
        return OllamaProvider(base_url=config.ollama_url, model=config.effective_model)
    if config.provider == "gemini" and config.gemini_api_key:
        return GeminiProvider(api_key=config.gemini_api_key, model=config.effective_model)
    return None


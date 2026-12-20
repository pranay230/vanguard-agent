"""Pluggable LLM client supporting Gemini, OpenAI, Anthropic, Ollama, and Mock."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from typing import Any

import httpx

from vanguard.config import LLMConfig


class LLMClient(ABC):
    @abstractmethod
    def generate(self, system_prompt: str, user_prompt: str) -> str:
        """Return raw text response (expected JSON for patch proposals)."""


class GeminiClient(LLMClient):
    def __init__(self, api_key: str, model: str = "gemini-2.5-flash", temperature: float = 0.0, max_tokens: int = 4096) -> None:
        self.api_key = api_key
        self.model = model or "gemini-2.5-flash"
        self.temperature = temperature
        self.max_tokens = max_tokens

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        payload: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": self.temperature,
                "maxOutputTokens": self.max_tokens,
                "responseMimeType": "application/json",
            },
        }
        with httpx.Client(timeout=90.0) as client:
            resp = client.post(url, params={"key": self.api_key}, json=payload)
            resp.raise_for_status()
            data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            return ""
        parts = (candidates[0].get("content") or {}).get("parts") or []
        return "".join(str(p.get("text", "")) for p in parts)


class OpenAIClient(LLMClient):
    def __init__(self, api_key: str, model: str = "gpt-4.1-mini", temperature: float = 0.0, max_tokens: int = 4096) -> None:
        self.api_key = api_key
        self.model = model or "gpt-4.1-mini"
        self.temperature = temperature
        self.max_tokens = max_tokens

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        url = "https://api.openai.com/v1/chat/completions"
        headers = {"Authorization": f"Bearer {self.api_key}"}
        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=90.0) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        return str(data["choices"][0]["message"]["content"])


class AnthropicClient(LLMClient):
    def __init__(self, api_key: str, model: str = "claude-sonnet-4-20250514", temperature: float = 0.0, max_tokens: int = 4096) -> None:
        self.api_key = api_key
        self.model = model or "claude-sonnet-4-20250514"
        self.temperature = temperature
        self.max_tokens = max_tokens

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self.model,
            "system": system_prompt,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        with httpx.Client(timeout=90.0) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        return "".join(str(b.get("text", "")) for b in data.get("content", []))


class OllamaClient(LLMClient):
    def __init__(self, host: str = "http://localhost:11434", model: str = "qwen2.5-coder:7b", temperature: float = 0.0) -> None:
        self.host = host.rstrip("/")
        self.model = model or "qwen2.5-coder:7b"
        self.temperature = temperature

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        url = f"{self.host}/api/chat"
        payload: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": self.temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        return str((data.get("message") or {}).get("content", ""))


class ScriptedMockClient(LLMClient):
    """Deterministic mock LLM client for offline unit/integration tests."""

    def __init__(self, responses: list[str | dict[str, Any]]) -> None:
        self._responses = [
            json.dumps(r) if isinstance(r, dict) else r for r in responses
        ]
        self.calls: list[tuple[str, str]] = []

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append((system_prompt, user_prompt))
        if not self._responses:
            raise RuntimeError("ScriptedMockClient exhausted all queued responses.")
        return self._responses.pop(0)


def build_llm_client(cfg: LLMConfig) -> LLMClient:
    """Resolve an LLMClient from explicit config or environment variables."""
    provider = (cfg.provider or "auto").lower()

    if provider == "auto":
        if os.getenv("GEMINI_API_KEY"):
            provider = "gemini"
        elif os.getenv("OPENAI_API_KEY"):
            provider = "openai"
        elif os.getenv("ANTHROPIC_API_KEY"):
            provider = "anthropic"
        elif os.getenv("OLLAMA_HOST"):
            provider = "ollama"
        else:
            raise RuntimeError(
                "No LLM API key found. Set GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, "
                "or OLLAMA_HOST, or pass --provider."
            )

    if provider == "gemini":
        key = os.getenv("GEMINI_API_KEY")
        if not key:
            raise RuntimeError("GEMINI_API_KEY is not set.")
        return GeminiClient(key, cfg.model, cfg.temperature, cfg.max_tokens)
    if provider == "openai":
        key = os.getenv("OPENAI_API_KEY")
        if not key:
            raise RuntimeError("OPENAI_API_KEY is not set.")
        return OpenAIClient(key, cfg.model, cfg.temperature, cfg.max_tokens)
    if provider == "anthropic":
        key = os.getenv("ANTHROPIC_API_KEY")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set.")
        return AnthropicClient(key, cfg.model, cfg.temperature, cfg.max_tokens)
    if provider == "ollama":
        host = os.getenv("OLLAMA_HOST", "http://localhost:11434")
        return OllamaClient(host, cfg.model, cfg.temperature)

    raise ValueError(f"Unsupported LLM provider: {provider}")

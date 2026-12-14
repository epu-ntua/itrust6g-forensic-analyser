"""Tests for the Ollama provider (no server needed: requests is mocked)."""
from __future__ import annotations

import pytest
import requests

from sigmagen.generation import generator


class _Resp:
    def __init__(self, status: int = 200, payload: dict | None = None, text: str = "") -> None:
        self.status_code = status
        self.ok = status < 400
        self._payload = payload or {}
        self.text = text

    def json(self) -> dict:
        return self._payload

    def raise_for_status(self) -> None:
        if not self.ok:
            raise requests.HTTPError(str(self.status_code))


@pytest.fixture
def ollama(monkeypatch):
    monkeypatch.setattr(generator, "OLLAMA_URL", "http://ollama.test")
    monkeypatch.setattr(generator, "OLLAMA_MODEL", "sigmagen-qwen3-1.7b")
    monkeypatch.setattr(generator, "OLLAMA_KEEP_ALIVE", "")
    monkeypatch.setattr(generator, "OLLAMA_API", "auto")
    monkeypatch.setattr(generator, "OLLAMA_API_KEY", "")
    return generator.OllamaProvider()


@pytest.fixture
def router(monkeypatch):
    """An OpenAI-compatible router (URL ending in /v1) with an API key."""
    monkeypatch.setattr(generator, "OLLAMA_URL", "https://router.test/v1")
    monkeypatch.setattr(generator, "OLLAMA_MODEL", "sigmagen-qwen3-1.7b")
    monkeypatch.setattr(generator, "OLLAMA_KEEP_ALIVE", "30m")
    monkeypatch.setattr(generator, "OLLAMA_API", "auto")
    monkeypatch.setattr(generator, "OLLAMA_API_KEY", "sk-test")
    return generator.OllamaProvider()


def test_get_provider_returns_ollama(ollama):
    assert isinstance(generator.get_provider(override="ollama"), generator.OllamaProvider)


def test_missing_config_raises(monkeypatch):
    monkeypatch.setattr(generator, "OLLAMA_URL", "")
    with pytest.raises(ValueError, match="OLLAMA_URL"):
        generator.OllamaProvider()


def test_request_body_matches_local_settings(ollama):
    body = ollama.request_body("SYS", "USER")
    assert body["model"] == "sigmagen-qwen3-1.7b"
    assert body["stream"] is False and body["think"] is False
    assert body["messages"] == [{"role": "system", "content": "SYS"},
                                {"role": "user", "content": "USER"}]
    assert body["options"] == {
        "temperature": generator.LOCAL_TEMPERATURE,
        "top_p": generator.LOCAL_TOP_P,
        "top_k": generator.LOCAL_TOP_K,
        "repeat_penalty": generator.LOCAL_REPETITION_PENALTY,
        "num_predict": generator.LOCAL_MAX_NEW_TOKENS,
    }
    assert "keep_alive" not in body


def test_keep_alive_is_sent_when_set(ollama, monkeypatch):
    monkeypatch.setattr(generator, "OLLAMA_KEEP_ALIVE", "30m")
    assert ollama.request_body("s", "u")["keep_alive"] == "30m"


def test_generate_returns_message_content(ollama, monkeypatch):
    calls = []

    def fake_post(url, json, timeout, headers=None):
        calls.append((url, json, headers))
        return _Resp(payload={"message": {"role": "assistant", "content": "title: X\n"}})

    monkeypatch.setattr(requests, "post", fake_post)
    assert ollama.generate("s", "u") == "title: X\n"
    assert calls[0][0] == "http://ollama.test/api/chat"
    assert calls[0][2] == {}  # no key configured: no Authorization header


def test_generate_http_error_names_status_and_model(ollama, monkeypatch):
    monkeypatch.setattr(requests, "post",
                        lambda *a, **k: _Resp(404, text='{"error":"model not found"}'))
    with pytest.raises(RuntimeError, match="404.*sigmagen-qwen3-1.7b"):
        ollama.generate("s", "u")


def test_generate_unreachable(ollama, monkeypatch):
    def boom(*a, **k):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(requests, "post", boom)
    with pytest.raises(RuntimeError, match="not reachable"):
        ollama.generate("s", "u")


def test_model_available(monkeypatch):
    monkeypatch.setattr(generator, "OLLAMA_URL", "http://ollama.test")
    monkeypatch.setattr(generator, "OLLAMA_MODEL", "sigmagen-qwen3-1.7b")
    tags = {"models": [{"name": "sigmagen-qwen3-1.7b:latest"}, {"name": "qwen3:32b"}]}
    monkeypatch.setattr(requests, "get", lambda *a, **k: _Resp(payload=tags))
    assert generator.ollama_model_available() is True
    monkeypatch.setattr(generator, "OLLAMA_MODEL", "other")
    assert generator.ollama_model_available() is False


def test_api_is_guessed_from_the_url(ollama, router, monkeypatch):
    assert ollama.api == "native"
    assert router.api == "openai"
    monkeypatch.setattr(generator, "OLLAMA_API", "native")
    assert generator.ollama_api() == "native"


def test_router_request_and_response(router, monkeypatch):
    calls = []

    def fake_post(url, json, timeout, headers=None):
        calls.append((url, json, headers))
        return _Resp(payload={"choices": [{"message": {"role": "assistant", "content": "title: R\n"}}]})

    monkeypatch.setattr(requests, "post", fake_post)
    assert router.generate("SYS", "USER") == "title: R\n"
    url, body, headers = calls[0]
    assert url == "https://router.test/v1/chat/completions"
    assert headers == {"Authorization": "Bearer sk-test"}
    assert body == {
        "model": "sigmagen-qwen3-1.7b", "stream": False,
        "messages": [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USER"}],
        "temperature": generator.LOCAL_TEMPERATURE, "max_tokens": generator.LOCAL_MAX_NEW_TOKENS,
        "top_p": generator.LOCAL_TOP_P,
    }  # no Ollama-only fields (think, options, keep_alive) on the OpenAI API


def test_router_missing_key_error_is_reported(router, monkeypatch):
    monkeypatch.setattr(requests, "post", lambda *a, **k: _Resp(
        401, text='{"error":{"message":"missing API key","code":"missing_api_key"}}'))
    with pytest.raises(RuntimeError, match="401.*missing API key"):
        router.generate("s", "u")


def test_router_model_available(router, monkeypatch):
    seen = {}

    def fake_get(url, headers=None, timeout=None):
        seen.update(url=url, headers=headers)
        return _Resp(payload={"object": "list", "data": [{"id": "sigmagen-qwen3-1.7b"}, {"id": "qwen3:32b"}]})

    monkeypatch.setattr(requests, "get", fake_get)
    assert generator.ollama_model_available() is True
    assert seen == {"url": "https://router.test/v1/models", "headers": {"Authorization": "Bearer sk-test"}}


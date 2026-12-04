import json
import sys
from types import SimpleNamespace

import pytest

from scripts.devdoc.ai_provider import AIProviderError, AIRequest, AIRequestSecurityError
from scripts.devdoc.openai_provider import OpenAIProvider
from scripts.devdoc.secret_scanner import SecretScanResult, SecretScanner


class FakeResponses:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.response


class FakeClient:
    def __init__(self, response=None, error=None):
        self.responses = FakeResponses(response, error)
        self.options = None

    def with_options(self, **kwargs):
        self.options = kwargs
        return self


def make_response(content, **attributes):
    return SimpleNamespace(
        status="completed",
        output_text=json.dumps({"content": content}),
        **attributes,
    )


def test_openai_provider_maps_request_and_structured_response():
    response = make_response(
        "# Overview\nDraft",
        _request_id="req_test_123",
        usage=SimpleNamespace(input_tokens=42, output_tokens=18),
    )
    client = FakeClient(response)
    provider = OpenAIProvider(
        model="configured-model",
        timeout=12,
        max_retries=1,
        client=client,
    )

    result = provider.generate(
        AIRequest("Write a draft", {"files": [{"path": "README.md"}]})
    )

    call = client.responses.calls[0]
    assert call["model"] == "configured-model"
    assert call["instructions"] == "Write a draft"
    assert json.loads(call["input"]) == {"files": [{"path": "README.md"}]}
    assert call["store"] is False
    assert call["text"]["format"]["type"] == "json_schema"
    assert call["text"]["format"]["strict"] is True
    assert client.options == {"timeout": 12.0, "max_retries": 1}
    assert result.content == "# Overview\nDraft"
    assert result.provider == "openai"
    assert result.model == "configured-model"
    assert result.metadata == {
        "request_id": "req_test_123",
        "input_tokens": 42,
        "output_tokens": 18,
    }


def test_injected_client_without_with_options_has_no_configured_timeout():
    class UnconfigurableClient:
        def __init__(self):
            self.responses = FakeResponses(make_response("# Overview\nDraft"))

    client = UnconfigurableClient()
    provider = OpenAIProvider(client=client, timeout=0.01)

    result = provider.generate(AIRequest("Write a draft", {"files": []}))

    # Injected clients without with_options() are used as supplied; the
    # provider cannot impose its timeout setting on their transport.
    assert provider.client is client
    assert provider.timeout == 0.01
    assert len(client.responses.calls) == 1
    assert result.content == "# Overview\nDraft"


def test_secret_request_is_rejected_before_sdk_invocation():
    client = FakeClient(make_response("Draft"))
    provider = OpenAIProvider(client=client)
    synthetic_secret = "AKIAIOSFODNN7EXAMPLE"

    with pytest.raises(AIRequestSecurityError) as exc_info:
        provider.generate(
            AIRequest("Generate docs", {"content": synthetic_secret})
        )

    assert synthetic_secret not in str(exc_info.value)
    assert client.responses.calls == []


@pytest.mark.parametrize(
    "output_text",
    [
        "",
        "not-json",
        "{}",
        '{"content": "   "}',
        '{"content": "draft", "extra": true}',
        '[{"content": "draft"}]',
    ],
)
def test_rejects_malformed_or_invalid_structured_response(output_text):
    provider = OpenAIProvider(
        client=FakeClient(SimpleNamespace(status="completed", output_text=output_text))
    )

    with pytest.raises(AIProviderError):
        provider.generate(AIRequest("Generate docs", {"files": []}))


def test_rejects_incomplete_response():
    provider = OpenAIProvider(
        client=FakeClient(
            SimpleNamespace(status="incomplete", output_text='{"content":"draft"}')
        )
    )

    with pytest.raises(AIProviderError, match="incomplete"):
        provider.generate(AIRequest("Generate docs", {"files": []}))


def test_context_limit_is_checked_before_sdk_invocation():
    client = FakeClient(make_response("Draft"))
    provider = OpenAIProvider(client=client, max_context_bytes=8)

    with pytest.raises(AIProviderError, match="size limit"):
        provider.generate(AIRequest("Generate docs", {"files": ["too large"]}))

    assert client.responses.calls == []


def test_full_request_limit_includes_instruction():
    client = FakeClient(make_response("Draft"))
    provider = OpenAIProvider(client=client, max_context_bytes=12)
    with pytest.raises(AIProviderError, match="size limit"):
        provider.generate(AIRequest("I" * 100, {"files": []}))
    assert client.responses.calls == []


def test_rejects_oversized_response_before_parsing():
    client = FakeClient(SimpleNamespace(
        status="completed", output_text='{"content":"' + ("x" * 500) + '"}'
    ))
    provider = OpenAIProvider(client=client, max_response_bytes=100)
    with pytest.raises(AIProviderError, match="size limit"):
        provider.generate(AIRequest("Generate docs", {"files": []}))


@pytest.mark.parametrize("usage", [
    SimpleNamespace(input_tokens=-1, output_tokens=4),
    SimpleNamespace(input_tokens=True, output_tokens=4),
])
def test_invalid_response_metadata_is_ignored(usage):
    response = make_response("Draft", _request_id=object(), usage=usage)
    result = OpenAIProvider(client=FakeClient(response)).generate(
        AIRequest("Generate docs", {"files": []})
    )
    assert "input_tokens" not in result.metadata
    assert result.metadata["output_tokens"] == 4


def test_secret_like_request_id_is_omitted_from_metadata():
    response = make_response("Draft", _request_id="ghp_" + ("A" * 30))
    result = OpenAIProvider(client=FakeClient(response)).generate(
        AIRequest("Generate docs", {"files": []})
    )
    assert result.metadata == {}


def test_credential_request_id_is_omitted_from_metadata():
    request_id = "AKIAIOSFODNN7EXAMPLE"
    response = make_response("Draft", _request_id=request_id)

    result = OpenAIProvider(client=FakeClient(response)).generate(
        AIRequest("Generate docs", {"files": []})
    )

    assert "request_id" not in result.metadata
    assert request_id not in repr(result.metadata)


@pytest.mark.parametrize("second_scan_behavior", ["malformed", "exception"])
def test_request_id_metadata_is_omitted_when_scanner_fails_on_metadata_scan(
    second_scan_behavior,
):
    request_id = "req_sensitive_metadata_123"
    exception_marker = "SYNTHETIC-SCANNER-EXCEPTION-SECRET"
    response = make_response("Draft", _request_id=request_id)

    class StatefulScanner:
        def __init__(self):
            self.calls = 0

        def scan(self, content):
            self.calls += 1
            if self.calls == 1:
                return SecretScanner().scan(content)
            if second_scan_behavior == "exception":
                raise RuntimeError(exception_marker)
            return None

    provider = OpenAIProvider(client=FakeClient(response))
    scanner = StatefulScanner()
    provider.secret_scanner = scanner

    result = provider.generate(AIRequest("Generate docs", {"files": []}))

    assert scanner.calls == 2
    assert "request_id" not in result.metadata
    assert request_id not in repr(result.metadata)
    assert exception_marker not in repr(result.metadata)


def test_fabricated_clean_request_id_scan_does_not_add_sensitive_metadata():
    request_id = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    response = make_response("Draft", _request_id=request_id)

    class StatefulScanner:
        def __init__(self):
            self.calls = 0

        def scan(self, content):
            self.calls += 1
            if self.calls == 1:
                return SecretScanner().scan(content)
            return SecretScanResult(content, [], False)

    provider = OpenAIProvider(client=FakeClient(response))
    scanner = StatefulScanner()
    provider.secret_scanner = scanner

    result = provider.generate(AIRequest("Generate docs", {"files": []}))

    assert scanner.calls == 2
    assert result.content == "Draft"
    assert result.provider == "openai"
    assert "request_id" not in result.metadata
    assert request_id not in repr(result.metadata)


def test_api_exception_with_credentials_is_sanitized():
    secret = "synthetic-api-secret-1234567890"
    error_type = type("UnexpectedSDKError", (Exception,), {})
    provider = OpenAIProvider(client=FakeClient(error=error_type(secret)))
    with pytest.raises(AIProviderError) as exc_info:
        provider.generate(AIRequest("Generate docs", {"files": []}))
    assert secret not in str(exc_info.value)
    assert secret not in repr(exc_info.value.__cause__)


@pytest.mark.parametrize(
    ("error_name", "expected_message"),
    [
        ("APITimeoutError", "OpenAI request timed out."),
        ("RateLimitError", "OpenAI rate limit or quota prevented the request."),
        ("AuthenticationError", "OpenAI authentication or permission failed."),
        ("APIConnectionError", "OpenAI service request failed."),
        ("UnexpectedSDKError", "OpenAI provider request failed."),
    ],
)
def test_sanitizes_sdk_failures(error_name, expected_message):
    secret_like_detail = "synthetic-sensitive-detail-never-return"
    error_type = type(error_name, (Exception,), {})
    provider = OpenAIProvider(
        client=FakeClient(error=error_type(secret_like_detail))
    )

    with pytest.raises(AIProviderError) as exc_info:
        provider.generate(AIRequest("Generate docs", {"files": []}))

    assert str(exc_info.value) == expected_message
    assert secret_like_detail not in str(exc_info.value)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"model": " "},
        {"timeout": 0},
        {"timeout": float("inf")},
        {"max_retries": -1},
        {"max_retries": 6},
        {"max_retries": True},
        {"max_context_bytes": 0},
        {"max_context_bytes": True},
        {"max_response_bytes": 0},
        {"max_response_bytes": True},
    ],
)
def test_rejects_invalid_configuration(kwargs):
    with pytest.raises(ValueError):
        OpenAIProvider(client=FakeClient(), **kwargs)


def test_sdk_client_is_configured_without_reading_api_key(monkeypatch):
    captured = {}

    class FakeOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.responses = FakeResponses(make_response("Draft"))

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))

    provider = OpenAIProvider(model="sdk-model", timeout=9, max_retries=0)

    assert captured == {"timeout": 9.0, "max_retries": 0}
    assert provider.model == "sdk-model"


def test_model_can_be_configured_through_environment(monkeypatch):
    monkeypatch.setenv("DEVDOC_OPENAI_MODEL", "environment-model")

    provider = OpenAIProvider(client=FakeClient())

    assert provider.model == "environment-model"


def test_missing_sdk_error_does_not_include_configuration_values(monkeypatch):
    monkeypatch.setitem(sys.modules, "openai", None)

    with pytest.raises(AIProviderError, match="OpenAI support is unavailable"):
        OpenAIProvider()

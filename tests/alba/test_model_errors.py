"""Provider failures must be actionable without exposing exception data."""
import json
from types import SimpleNamespace
from unittest.mock import Mock
import httpx
import pytest
from openai import APIStatusError, APIConnectionError, APITimeoutError
from alba_security.llm import write_narrative
from alba_security.model_errors import safe_generation_failure
from alba_security.reports import ReportGenerationError

PRIVATE = "PRIVATE_KEY_PROMPT_AND_ACCOUNT_DATA"


@pytest.mark.parametrize("status,provider_code,expected", [
    (401, "invalid_api_key", "AI_PROVIDER_AUTH"),
    (403, "permission_denied", "AI_PROVIDER_PERMISSION"),
    (404, "model_not_found", "AI_MODEL_UNAVAILABLE"),
    (429, "insufficient_quota", "AI_PROVIDER_QUOTA"),
    (429, "rate_limit_exceeded", "AI_PROVIDER_RATE_LIMIT"),
    (400, "invalid_request_error", "AI_PROVIDER_REQUEST"),
    (422, "invalid_request_error", "AI_PROVIDER_REQUEST"),
    (503, "server_error", "AI_PROVIDER_UNAVAILABLE"),
    (409, PRIVATE, "AI_PROVIDER_REJECTED"),
])
def test_provider_errors_are_classified_without_private_details(status, provider_code, expected, caplog):
    request = httpx.Request("POST", "https://api.openai.com/v1/responses", headers={"Authorization": "Bearer " + PRIVATE})
    error = APIStatusError(PRIVATE, response=httpx.Response(status, request=request), body={"code": provider_code, "message": PRIVATE})
    client = Mock(); client.responses.create.side_effect = error
    data = {"scan": {"score": 30, "severity": "Medium"}}
    with pytest.raises(ReportGenerationError) as caught:
        write_narrative(data, client=client, model="test-model")
    assert expected in str(caught.value)
    assert PRIVATE not in str(caught.value) + caplog.text
    assert "no result was saved" in str(caught.value)
    assert data == {"scan": {"score": 30, "severity": "Medium"}}
    assert client.responses.create.call_count == 1


@pytest.mark.parametrize("error_type,expected", [(APITimeoutError, "AI_PROVIDER_TIMEOUT"), (APIConnectionError, "AI_PROVIDER_CONNECTION")])
def test_connection_errors_are_safe(error_type, expected):
    request = httpx.Request("POST", "https://api.openai.com/v1/responses")
    error = error_type(request=request)
    assert safe_generation_failure(error)[0] == expected


@pytest.mark.parametrize("response,expected", [
    (SimpleNamespace(status="incomplete", output_text=PRIVATE), "AI_RESPONSE_INCOMPLETE"),
    (SimpleNamespace(status="completed", output_text=PRIVATE), "AI_RESPONSE_INVALID"),
    (SimpleNamespace(status="completed", output_text=json.dumps({"summary": "The recorded evidence needs investigation.", "evidence_codes": ["invented"], "recommendation_codes": ["investigate"]})), "AI_RESPONSE_INVALID"),
])
def test_response_validation_stays_strict_and_safe(response, expected, caplog):
    client = Mock(); client.responses.create.return_value = response
    with pytest.raises(ReportGenerationError) as caught:
        write_narrative({}, client=client, model="test-model")
    assert expected in str(caught.value)
    assert PRIVATE not in str(caught.value) + caplog.text


def test_unexpected_exception_text_is_not_exposed(caplog):
    client = Mock(); client.responses.create.side_effect = RuntimeError(PRIVATE)
    with pytest.raises(ReportGenerationError, match="AI_GENERATION_FAILED") as caught:
        write_narrative({}, client=client, model="test-model")
    assert PRIVATE not in str(caught.value) + caplog.text

"""Score-tampering contract checks without starting a network/event-loop client.

These validate the same production request models and scorer. HTTP endpoint
behaviour is covered separately in test_score_tampering.py.
"""
import pytest
from pydantic import ValidationError

from main import ExtensionScanRequest
from alba_security.api import ScanCreate
from alba_security.risk import SignalInput, assess


@pytest.mark.parametrize("forged", [
    pytest.param({"score": 0}, id="forged-zero-score"),
    pytest.param({"severity": "Low"}, id="forged-low-severity"),
    pytest.param({"points": 0}, id="forged-top-level-points"),
    pytest.param({"findings": [{"code": "malicious_url", "points": 0}]}, id="forged-finding-points"),
    pytest.param({"policy": {"signals": [{"code": "malicious_url", "points": 0}]}}, id="forged-scoring-policy"),
    pytest.param({"signals": [{"code": "malicious_url", "status": "clear"}]}, id="forged-clear-reputation"),
    pytest.param({"signals": [{"code": "malicious_url", "status": "detected"}]*2}, id="injected-duplicate-findings"),
    pytest.param({"domain_age": {"status": "Known", "age_days": 9000}}, id="forged-domain-age"),
])
def test_manual_request_contract_rejects_client_scoring(forged):
    with pytest.raises(ValidationError) as error:
        ExtensionScanRequest.model_validate({"target": "https://example.com/", **forged})
    assert any(item["type"] == "extra_forbidden" for item in error.value.errors())
    assert ExtensionScanRequest.model_validate({"target": "https://example.com/"}).target == "https://example.com/"


@pytest.mark.parametrize("points", [0, -80, 1000])
def test_ingest_request_contract_rejects_client_points(points):
    with pytest.raises(ValidationError) as error:
        ScanCreate.model_validate({
            "device_id": "isolated-contract-test", "device_name": "Isolated contract test",
            "target_kind": "url", "target": "https://example.com/",
            "signals": [{"code": "malicious_url", "status": "detected", "points": points}],
        })
    assert any(item["type"] == "extra_forbidden" for item in error.value.errors())


@pytest.mark.parametrize("second_status", ["detected", "clear", "unknown"])
def test_scorer_rejects_duplicate_code_instead_of_inflating_score(second_status):
    with pytest.raises(ValueError, match="Duplicate risk signal"):
        assess([SignalInput(code="malicious_url", status="detected"),
                SignalInput(code="malicious_url", status=second_status)])


def test_validated_control_keeps_server_owned_eighty_point_score():
    result = assess([SignalInput(code="malicious_url", status="detected")])
    assert (result.score, result.severity, result.findings[0].points) == (80, "Critical", 80)

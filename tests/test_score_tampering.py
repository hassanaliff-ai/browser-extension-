"""STRIDE Tampering probes against the real API with isolated provider fixtures.

These exercise local request validation and persisted results, not a deployed
backend or live provider. Run with the network-blocking review plugin.
"""
from copy import deepcopy

import pytest
from sqlalchemy import select

from alba_security.models import Alert, Finding, Scan, SecurityEvent
from tests.test_extension import extension_client, mock_lookup


def _snapshot(monitor):
    with monitor.state.session_factory() as db:
        return {
            "scans": [(row.id, row.score, row.severity) for row in db.scalars(select(Scan).order_by(Scan.id))],
            "findings": [(row.id, row.points) for row in db.scalars(select(Finding).order_by(Finding.id))],
            "alerts": [row.id for row in db.scalars(select(Alert).order_by(Alert.id))],
            "events": [row.id for row in db.scalars(select(SecurityEvent).order_by(SecurityEvent.id))],
        }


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
def test_manual_scan_rejects_caller_scoring_and_preserves_previous_result(extension_client, monkeypatch, forged):
    client, monitor, application = extension_client
    lookup = mock_lookup(application, "malicious")
    monkeypatch.setattr(application.state.domain_age, "lookup", lambda _target: {"status": "Known", "age_days": 90})
    control = client.post("/extension/scan", json={"target": "https://example.com/"})
    assert control.status_code == 201, control.text
    assert (control.json()["score"], control.json()["severity"]) == (80, "Critical")
    before = _snapshot(monitor)
    calls_before = lookup.await_count

    attack = client.post("/extension/scan", json={"target": "https://example.com/", **deepcopy(forged)})

    assert attack.status_code == 422, attack.text
    assert any(error["type"] == "extra_forbidden" for error in attack.json()["detail"])
    assert lookup.await_count == calls_before, "Rejected attack must not trigger a provider lookup"
    assert _snapshot(monitor) == before, "Rejected attack changed persisted security results"
    saved = client.get("/monitor/api/my/scans/"+control.json()["id"])
    assert saved.status_code == 200, saved.text
    assert (saved.json()["score"], saved.json()["severity"]) == (80, "Critical")


def _ingest(client, signals, *, headers=None):
    return client.post("/monitor/api/scans", json={
        "device_id": "tamper-lab-device", "device_name": "Isolated tampering lab",
        "target_kind": "url", "target": "https://example.com/", "signals": signals,
    }, headers={"X-Ingest-Token": "extension-test-ingest"} if headers is None else headers)


@pytest.mark.parametrize("second_status", ["detected", "clear", "unknown"])
def test_trusted_ingestion_cannot_inflate_score_with_duplicate_signal(extension_client, second_status):
    client, monitor, _application = extension_client
    signals = [{"code": "malicious_url", "status": "detected"}]
    control = _ingest(client, signals)
    assert control.status_code == 201, control.text
    assert control.json()["score"] == 80
    before = _snapshot(monitor)

    attack = _ingest(client, signals+[{"code": "malicious_url", "status": second_status}])

    assert attack.status_code == 422, attack.text
    assert "Duplicate risk signal" in attack.json()["detail"]
    assert _snapshot(monitor) == before


@pytest.mark.parametrize("points", [0, -80, 1000])
def test_ingestion_rejects_caller_points_before_persistence(extension_client, points):
    client, monitor, _application = extension_client
    before = _snapshot(monitor)
    attack = _ingest(client, [{"code": "malicious_url", "status": "detected", "points": points}])
    assert attack.status_code == 422, attack.text
    assert any(error["type"] == "extra_forbidden" for error in attack.json()["detail"])
    assert _snapshot(monitor) == before


def test_user_session_does_not_substitute_for_separate_ingestion_token(extension_client):
    client, monitor, _application = extension_client
    before = _snapshot(monitor)
    attack = _ingest(client, [{"code": "malicious_url", "status": "clear"}], headers={})
    assert attack.status_code in (401, 403), attack.text
    assert _snapshot(monitor) == before

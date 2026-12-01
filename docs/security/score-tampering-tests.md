# Score tampering tests

These STRIDE Tampering tests exercise the retained local backend source through
FastAPI TestClient. They are not attacks against the deployed cloud service.

## Manual scan boundary

The control submits a destination with a mocked malicious reputation result and
a mocked established registration age. The expected stored result is 80 points
and Critical severity under the default policy.

Eight requests then attempt to supply a score, severity, top-level points,
finding points, replacement policy, clear reputation signals, duplicate signals,
or an invented domain age. Each must return HTTP 422 before another provider
lookup. Scans, findings, alerts and security events must remain unchanged. Reading
the previous result must still return its original 80-point Critical assessment.

## Separate ingestion boundary

The machine ingestion route has a different trust contract. It accepts signal
codes and statuses from an authenticated ingestion identity, while points remain
server-controlled. Tests submit duplicate codes with detected, clear and unknown
statuses, and explicit points of zero, negative 80 and 1000. These requests must
return HTTP 422 without persisting a new scan or changing earlier results.

A user session alone must not authorise machine ingestion. The test without the
separate ingestion token must return HTTP 401 or 403 and preserve stored records.

## Isolation and evidence

Run `tests/test_score_tampering.py` with the project test dependencies and the
network-blocking review plugin. The supervised local runner also includes the
request-model checks in `tests/test_score_tampering_contract.py` and existing
risk regression tests. The `--component-only` runner option executes the models
and scorer without starting TestClient; its result must not be labelled an HTTP
integration result. It uses a clean environment, dummy credentials,
mocked provider results, in-memory fixture databases and blocked external TCP
connections. No real URL is submitted to a provider.

Retain the raw pytest log, JUnit XML, source revision and hashes alongside the
test-run metadata outside Git. Failures must remain in the record.

## Scope limits

Passing these cases establishes the tested behaviour of the local source and
fixtures. It does not verify the deployed backend revision, production database,
all user roles or every tampering technique. An authorised ingestion identity can
submit signal statuses by design; protecting that identity and the authenticity
of its evidence is a separate security requirement.

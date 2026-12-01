# Personal scan ownership and role boundary tests

## Threats and controls

The Information Disclosure scenario is an authenticated normal user substituting
another account's scan ID or requesting another account's cached explanation.
The Elevation of Privilege scenario is the same user calling global monitoring
routes or supplying a forged role header.

The implementation must derive the actor from a valid session, check server-owned
role grants and enforce ownership for personal records. Hiding interface controls
is not sufficient. A foreign personal ID should produce the same HTTP 404 result
as a nonexistent personal ID, without exposing private evidence.

## Controlled fixtures

`tests/test_scan_access_control.py` creates two active dummy normal-user accounts,
approved by a dummy owner, synthetic session tokens and two scans in a disposable
SQLite database. A seeded cached explanation contains an explicit test sentinel.
The fixture does not perform enrolment or two-factor login; those are tested
separately. It deliberately seeds valid sessions so the tests can isolate access
enforcement and expiry.

No website, reputation provider or AI model is contacted. Reading a previously
stored explanation tests its ownership boundary, not AI explanation quality.

## Component checks

Twelve checks call the actual ownership handlers with the isolated database or
evaluate the production permission function. They verify personal list filtering,
own-record access, foreign/missing ID handling, cached explanation ownership and
the role grants for seven global monitoring routes.

These direct calls do not exercise HTTP middleware or session authentication and
must not be described as an HTTP integration result.

## HTTP checks

Thirteen checks additionally exercise TestClient and the real API session and
route enforcement. They cover both users' personal records, query/header actor
spoofing, seven global monitoring reads, the cached explanation boundary, and
missing, invalid and expired sessions. Private error responses must use no-store
caching headers, denied reads must not reassign ownership, and another user's
valid session must remain usable after an expired token is rejected.

## Running and recording

Use the project's development test dependencies in an isolated environment:

```text
python -m pytest -p tests.security_network_guard tests/test_scan_access_control.py -vv -s
```

To run only the component checks, add `-k "not test_http"`. The network guard
blocks application TCP connections while allowing the runtime's internal
socket-pair operation. On Windows, the restricted automation environment may
still prevent that internal socket from starting; run HTTP checks in normal
PowerShell rather than weakening the application's controls.

Retain logs, JUnit output, source hashes and the exact execution scope outside
Git. Passing the local suite does not verify the deployed cloud revision or prove
that every possible access-control bypass has been tested. Broader administrator
and manager access remains governed by the existing reviewed policy.

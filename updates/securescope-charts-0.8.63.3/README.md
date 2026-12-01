# SecureScope chart integration handoff

This folder carries the newer dashboard severity charts and per-scan score
contributions without replacing the repository's older extension source tree.

## Contents

- `extension-ui.patch`: updates the 0.8.63-era UI and adds four chart modules.
- `extension-tests.patch`: adds chart checks and preserves the distinction
  between provider counts and server-owned policy scores.
- `ExtSecure-0.8.63.3-Risk-Charts.zip`: reviewed current cloud extension package,
  including the shortened score explanation and the boundary-aware detector.
- `package-manifest.json`: package checksum, exact file list and test scope.

## Integrating the UI

Use the current 0.8.63-era cloud extension source or extract its ZIP into an
isolated development folder. Preserve newer teammate changes. The older
`extension/` tree on this branch is not a replacement release.

From that development folder, check the UI patch with
`git apply --ignore-space-change --check PATH_TO_PATCH` before applying it with
`git apply --ignore-space-change PATH_TO_PATCH`. The whitespace option permits
the Windows CRLF context differences in this handoff; the context check still
requires the matching source code. Do the same for the test patch if the
development test tree is present. A failed context check requires a manual
merge; do not force the patch or replace newer UI code blindly.

The patches leave API configuration, CSP, permissions, authentication, approval
policy and risk weights unchanged. Preserve the current deployment configuration
and boundary-aware detector. Set appropriate release metadata in the integrated
build and run its tests before publishing or installing it.

The ZIP uses the existing Render origin. Verify its compatibility with the
intended deployment and back up the unpacked extension before updating it.
Preserve Chrome metadata and account storage. Reload extensions manually.

## Backend security additions on this branch

`tests/test_score_tampering.py` adds 15 local HTTP integration probes.
`tests/test_score_tampering_contract.py` adds 15 model/scoring probes. Alongside
the nine existing risk tests, the user-executed local suite passed 39 tests and
16 subtests on 1 December 2026 using dummy configuration, mocked providers,
in-memory databases and blocked external TCP connections.

See `docs/security/score-tampering-tests.md` for the trust boundaries and scope.
These additions are tests and documentation, not a new backend scoring policy.
Passing locally does not establish which revision is deployed in the cloud.
There is no backend restart requirement just to receive these tests.

## Validation limits

The chart candidate passed 372 automated tests and four isolated Chromium UI
checks with controlled account/scan fixtures. The final wording-only update
passed 30 relevant tests. Live account/provider workflows and the current cloud
backend revision were not re-verified by that chart validation.

No credentials, private evidence, account storage or academic documents are
included in this handoff.

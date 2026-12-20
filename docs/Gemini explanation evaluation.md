# Gemini scan explanation candidate

The scan explanation summary is assembled by the backend from the stored scan
severity, score, coverage, detected findings and unavailable checks. Gemini
selects one to three recommendation codes using a constrained schema. The
backend still validates the response before saving an explanation. Gemini does
not calculate or modify the risk verdict. Weekly/monthly reporting follows its
existing, separate path.

`recorded-evidence-v1` is included in the Gemini scan explanation cache context,
so explanations cached under the earlier format do not conceal the new behavior.

## Local regression checks

```text
python -m pytest -p tests.security_network_guard tests/alba/test_gemini_model.py tests/alba/test_intelligence.py tests/alba/test_model_errors.py
```

These checks use mocked transport and isolated fixtures. They do not measure
fresh Gemini output quality.

## One-off fresh evaluation

The frozen synthetic fixture has SHA-256
`b99b61fb8f4e232b48042ca37a5721e3cd8409f0514dd90461e8f997fb8b87a3`.
The unchanged runner makes 30 attempts, at least 15 seconds apart, using the
backend's existing private Gemini configuration. No production database or
account data is used. No provider key belongs in this repository or its output.

```text
python scripts/gemini_evaluation/gemini-quality-rerun-20261219.py --source . --output PRIVATE_DIRECTORY_OUTSIDE_GIT
```

If shell access is unavailable, an operator can explicitly invoke
`python scripts/run_gemini_candidate_build.py --run-live` once during a Render
build. This wrapper exports only the three allowlisted synthetic evidence files
to the service's private build logs. It is never part of normal API startup.
Restore the usual build command afterwards to prevent an unintended repeat.

Review every returned output against all five unchanged criteria. A failed or
unavailable generation counts against the 27/30 target. Keep the earlier live
15/30 result and saved-response replay separate from the fresh run. The summary
is deterministic backend text; the live model contribution is constrained
recommendation selection. A synthetic evaluation does not establish general
malware detection performance or production readiness.

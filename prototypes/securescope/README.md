# SecureScope backend used by ExtSecure

This directory retains the integrated backend contribution from Basel Mohammed
Alhawi. Its folder name is historical: `backend/primary.py` is the current API
factory started on Render by `scripts/start_cloud_api.py`. Keep the backend,
its static documentation assets and Python regression tests.

The current Chrome extension source is the repository-root `extension/`
directory. The former standalone `securescope-extension/`, its JavaScript-only
tests and its npm package file were retired during the 3 December 2026 source
cleanup. They are not required to run the combined ExtSecure extension.

## Current components

- `backend/primary.py` connects the SecureScope scan/RDAP contract to the shared
  ExtSecure authentication, Neon database, risk and administrator services.
- `backend/app.py` supplies the request models and retained compatibility API.
- `backend/rdap_lookup.py`, `virustotal.py` and `request_limits.py` retain their
  provider/compatibility responsibilities.
- `backend/static/` contains the API documentation assets and their licence.
- `test/test_*.py` contains the retained backend regression checks.
- `docs/` preserves the original integration contracts for reference.

## Verification

From the repository root, in the configured Python environment:

```text
python -m pytest
node --test extension/tests/*.test.js
```

The extension installed in Chrome uses the existing `ExtSecure Chrome Extension`
folder, and distribution uses `ExtSecure Chrome Extension.zip`. Preserve that
installed folder so its Chrome extension identity and profile storage remain
associated with the current installation.

See the root deployment configuration and `docs/Free independent hosting.md`
for the Render/Neon arrangement. Credentials and backups remain private.

# Live console updates — ExtSecure 0.8.74

## Quiet background updates (0.8.74)

Automatic updates fetch authorised data before changing the screen and patch
only changed content. They do not rebuild the navigation, show a loading
skeleton, restart the entrance animation or move focus. Search, chart filters,
caret selection, expanded details and the current reading position survive.
Unchanged responses cause no content mutations.

Updates wait while a visible form is dirty, a form control owns focus, a review
dialog is open or text is selected. Late responses cannot overwrite a newer
view or selection. Failed background reads leave the last content visible and
are retried; authentication revocation still removes protected content. Manual
navigation and explicit Refresh retain their normal loading behaviour.

Validation: the Node suite covers snapshot reads and stale-response identities;
`node extension/tests/quiet-refresh-browser.mjs` uses isolated headless Chrome
and fixture data to check nine presentation, editing and revocation conditions.
Install Playwright and Chrome, or set EXTSECURE_PLAYWRIGHT_MODULE to the module
location. These checks make no production requests.

## Original integration

Base: upstream 585152e06a014742236aab7f3fb1f07cbf72b202, 10 December 2026.

Integrated on 14 December 2026 with ExtSecure 0.8.71 (`64398e9`). The newer
account-expiry controls, shared URL/file/QR popup, logo animation and database
code are retained. The source and installable extension share version 0.8.72.
The cloud launcher uses one worker, the `websockets` implementation and a
1024-byte frame limit. HTTPS release packages retain the matching WSS CSP origin.

Local integration checks on 14 December 2026 passed: 391 extension checks and
154 isolated backend regressions. These include live-ticket replay and origin
checks, session revocation, account expiry during a connection, cross-user
ownership, role grants, newer account-validity controls, original scan contracts,
and packaging/server limits. Backend checks used temporary SQLite and a network
guard. They do not establish deployed WSS behaviour, PostgreSQL concurrency or
production load capacity.

## Behaviour

An open, signed-in extension console obtains a single-use ticket through the
existing authenticated HTTP API, then opens a WSS connection to the same cloud
host. The server sends a small change notice. The console retrieves the records
through its existing authorised HTTP routes. WebSockets do not calculate risk,
perform scans, change scores or grant access.

The backend compares authorised recent-record views every two seconds. This is
a polling-backed change watcher, not a database event bus or measured instant
delivery. Each connection may make up to six internal HTTP handler calls per
cycle. Queries run in-process, not across the network. Recent scans (limit 50),
website access requests, alerts, overview and account registrations are checked
only where the account role permits them. Changes outside those returned views
are not guaranteed to generate a notice. Devices and extension inventory retain
their existing periodic refresh. An idle unchanged connection receives heartbeats.

The client retains a 15-second periodic fallback for supported views, with
exponential reconnect delays capped at 60 seconds. Hidden consoles disconnect.
Reconnection requests a refresh so changes during disconnection can be recovered.
Refresh waits while a form is focused or dirty, a dialog is open, or a request is
in progress. Explicit navigation or form submission continues to work normally.

## Security boundary

- POST `/monitor/api/live-ticket` reuses session, role and device enforcement.
- `/monitor/api/live` requires an extension Origin and a ticket bound to it.
  Origin is a browser boundary, not a replacement for authentication.
- Tickets expire in 30 seconds, are single-use and travel in the first frame,
  never URL parameters. Only a SHA-256 ticket digest is indexed in memory.
  The associated session/device headers remain server-side in process memory
  for revalidation; they are not sent in notices or written to logs.
- The worker exposes a dedicated ticket action to trusted extension pages.
  The UI does not receive the account bearer token.
- Existing HTTP handlers recheck account access, device state and ownership on
  every server cycle. A revoked session closes the socket. Clients cannot select
  another actor or subscribe to arbitrary topics.
- Notices contain only `ready`, `changed` or `heartbeat`, with no scan data.
- Limits per process: 256 pending tickets, three per actor; 64 total socket
  connections including pre-authentication, two authenticated sockets per actor;
  five seconds to authenticate, 15 minutes before connection renewal.
- Application frames are limited to 1024 characters. Configure the ASGI server's
  WebSocket maximum frame size to 1024 bytes too; application checks alone do not
  prevent allocation of an oversized frame by the server.
- The CSP adds only `wss://extsecure-api-htg7.onrender.com`. The HTTPS API origin,
  Chrome permissions, local detector, suffix data, charts and navigation rules
  are preserved. No browsing or approval policy is changed.

## Deployment and verification

Run `pytest -p tests.security_network_guard
tests/test_live_updates.py tests/test_scan_access_control.py tests/test_live_release.py`
with the normal
backend dependencies in an isolated local environment. Tests use dummy accounts
and temporary SQLite; no cloud accounts or provider calls are required.

Recorded checks: 383 extension tests passed. On 10 December 2026 the user
ran the isolated backend runner on the laptop: all 43 tests passed in 8.58 seconds,
including HTTP/WebSocket authentication, ownership, ticket replay, revocation and
mounted-route checks. The earlier 20 component checks are a subset, not an extra
43 tests. The saved JUnit result was checked locally. No real cloud account,
deployed WSS connection, PostgreSQL behaviour or load benchmark is verified by
these local results.

The candidate patch has been reconciled with the newer source. Deploy the
backend before reloading the extension. The existing `requirements.txt` includes
`uvicorn[standard]` and its WebSocket server support. The capabilities response
advertises `live_updates` with protocol 1. Do not manually add that flag to an
older backend. Local tests do not establish that the deployed cloud connection
works; the real signed-in checks below must still be performed.

Run one backend worker, or provide sticky routing between the ticket HTTP request
and its WebSocket handshake. The ticket store is process-local. Multiple workers
without sticky routing are unsupported; shared ticket storage is future work.
Confirm the host supports WSS upgrade and proxy idle timeouts exceed 25 seconds.
The supplied cloud launcher sets the server frame limit to 1024 bytes. If using
a different launcher, set Uvicorn `--ws websockets --ws-max-size 1024`. Monitor resource use before increasing
the number of concurrent consoles. This version has no distributed event bus.

Only after deployment, verify a real signed-in console shows Live updates, a
second authorised session's new result refreshes the relevant view, another
normal user's private records do not appear, editing a form survives notices,
and interrupted WSS returns to Periodic updates. Test revocation and blocked
devices with disposable accounts. These deployment checks remain pending.

Back up the current unpacked extension, preserve `_metadata` and Chrome storage,
review newer local changes, then update the extension files. The user
reloads the existing extension manually. Do not remove it. The package is not an
installer and does not reload Chrome automatically. Retain the same installation
folder and extension identity; do not remove the extension or clear its storage.

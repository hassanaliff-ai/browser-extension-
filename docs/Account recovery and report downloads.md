# Account recovery and console update

Release 0.8.66 adds **Forgot password?** beside sign-in. The user supplies their
existing username, an unused authenticator code and a new password (12–128
characters), then confirms it. Recovery changes only the password: username,
role, approvals, authenticator, devices and security history remain intact.
All existing sessions and unfinished login challenges for that account are
revoked. Sign in with the new password and the next authenticator code.

My account also offers a signed-in password change with the current password
and fresh authenticator code. Neither flow creates another account. Losing
both the password and authenticator requires administrator-assisted identity
verification outside this self-service flow; usernames alone cannot reset it.

The backend stores Argon2id password overrides in `account_passwords`, including
for environment-provisioned accounts. Overrides survive restart and take
precedence over bootstrap passwords. The original authenticator encryption key
is retained. Shared attempt throttling, account lockout, atomic TOTP replay
protection and session revocation protect both flows. Audit records contain the
outcome only, never passwords or codes. Validation errors omit submitted values.

Apply migration `0014_account_passwords.sql` before deploying to a PostgreSQL
runtime role without schema creation privileges. Grant that runtime role only
SELECT, INSERT and UPDATE on this table. Never commit credentials or actual
account data.

Reports now offer **Download report document** alongside the JSON archive.
The document is a standalone HTML snapshot, readable offline and printable to
PDF using the browser. It contains the saved summary, statistics, recommendations
and complete saved evidence. It loads no remote resources, executes no scripts
and escapes stored text. Downloads retain the existing report access controls.

Overview cards enter with a short staggered movement; recorded values are shown
immediately without animated counters. Settings → Interface animations and the
device's reduced-motion preference stop the movement, including ongoing runs.

Devices and older-device tables no longer display Scans or Highest risk. Their
underlying scan evidence remains available in scan history and investigations.

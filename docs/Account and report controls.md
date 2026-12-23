# Account and report controls

Extension 0.8.73 separates account validity, browser sign-in and website approvals.

- Administrators and the head administrator can set a registered account's
  expiry date or unlimited validity during approval and change it later.
  Managers may approve lower-role accounts but cannot set or change their expiry.
  Changing validity is audited and revokes the account's existing sign-ins.
  The primary head account remains protected.
- Production sign-ins have no automatic session timeout. The API returns
  `expires_at: null` after successful password and authenticator verification.
  Sign-out, password/role changes, disabled accounts, revoked sessions and account
  expiry still deny access. Chrome keeps sign-in tokens in memory-only session
  storage. Login challenges and authenticator enrolment still expire.
  The retired `ADMIN_SESSION_TTL_SECONDS` environment setting is ignored.
- Monthly reports become due on the 2nd at 09:00 Asia/Riyadh, covering the
  previous completed UTC month. Weekly reports remain Sunday at 09:00, covering
  the previous Sunday–Saturday UTC week. Hourly catch-up remains idempotent.
  Neither report needs 30 active days. Optional ML history limits do not block
  reports with little or no activity.
- The console footer shows the current device date and time in the selected
  time zone and refreshes automatically. Historical evidence retains its original
  recorded timestamp; changing the clock display does not rewrite records.
- Managers, administrators and the head can remove an active threat block
  directly from its row, or reactivate a released block. Resolving the linked
  investigation first is not required; its status remains unchanged.
  Each change requires a reason, confirmation and the current revision. Source
  scan evidence and the audit trail are retained. New high-risk evidence blocks
  the destination again. Normal users cannot change blocks.

Deploy the backend change and reload the updated unpacked extension on each
device. A GitHub push does not replace another device's installed extension.

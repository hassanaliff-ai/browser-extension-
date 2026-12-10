# Account approval and validity

Release 0.8.70 lets an authorised reviewer choose **Unlimited (no expiry)** or
**Expire on a date and time** in Accounts → Review an access request. The choice
is required when approving in the console. Rejection does not need an expiry.
Managers can approve normal users; administrators can approve managers and normal
users; the head can approve all lower roles. Identity confirmation and a recorded
reason remain required.

The date input uses the device time zone shown beside it and sends an explicit
UTC timestamp. The accounts table and My account show the saved validity using
the user's display preferences. A null deadline means unlimited; it is separate
from the shorter lifetime of a sign-in session.

At the deadline, backend authentication denies existing sessions, new password
sign-ins and unfinished authenticator challenges. Existing approval-chain checks
also require the approving account to remain active and valid. Expired accounts
remain in the accounts table for review, without gaining API access.

Only the Head of Administrator can change an existing account's validity through
Accounts → Change account validity. A future deadline or unlimited access, explicit
confirmation and a reason are required. The change revokes existing sessions, so
the user must sign in again. It does not change the account's role or approval
chain. The primary head account remains protected. Approval and validity changes
are audited without passwords or authenticator secrets.

Before deploying the backend to an existing PostgreSQL database, apply
`sql/migrations/0015_account_validity.sql` with the database owner through the
database migration tool. It adds nullable `account_expires_at TIMESTAMPTZ` to
`registered_administrators`. Existing accounts remain unlimited. The restricted
runtime retains its existing table permissions; no schema privileges are needed.
Old clients that omit a deadline remain compatible and approve unlimited access.
SQLite development databases receive the nullable column on startup. Back up the
database before operator schema changes.

Replace files in the same unpacked extension folder and reload ExtSecure at
`chrome://extensions`. Publishing the source or ZIP does not reload Chrome.

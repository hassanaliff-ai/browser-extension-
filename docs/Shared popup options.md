# Shared popup options

Release 0.8.71 uses the same signed-in popup for normal users, managers,
administrators and the head: current destination, File check, QR check,
Dashboard, Website access, account settings and connection recovery.

Managers can now submit URL and file checks, including QR destinations decoded
locally and explicitly submitted for a URL check. Their dashboard includes
Downloaded-file checks. Scan records retain the submitting account's ownership;
without a linked device, manager file checks use their own personal device
identity rather than trusting device or extension identifiers from input.

This change preserves role-specific dashboard permissions, account approval
rules, device approval, authentication and expiry enforcement. Blocked or
unapproved devices still show connection recovery. Browser/internal pages still
disable current-page checking until an HTTP(S) destination is available.

Update the backend and replace files in the same unpacked extension folder, then
reload ExtSecure at `chrome://extensions`. No database migration is required.

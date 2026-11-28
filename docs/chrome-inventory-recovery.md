# Chrome inventory recovery

Release 0.8.65 keeps Chrome extension inventory optional. Device registration and
the last saved inventory do not establish that the current browser has granted
inventory access.

- Connect or Sync requests the declared optional `management` permission from
  the user's click. Chrome resolves an already-granted request without another
  permission prompt; a stale UI flag cannot skip a denied permission.
- The worker checks permission and `management.getAll` before fetching control
  directives or uploading a snapshot.
- Permission granted with no available inventory API produces a recovery panel
  with an explicit **Restart ExtSecure** action. It does not restart silently,
  remove device pairing, or clear saved inventory.
- Enumeration failure or a non-array response is an error, never an invented
  empty inventory. A valid empty array remains a legitimate browser result.

To update an unpacked installation, replace the files in its existing folder,
then click **Reload** on its card at `chrome://extensions`. Reopen ExtSecure and
use **My account → Connect Chrome extensions**. Keep the existing profile and
browser storage so its device identity is retained.

The regression tests execute the real UI handler and worker with controlled
Chrome/DOM doubles. They verify unavailable APIs, stale permission state,
refusal, malformed results and recovery. They do not establish the permission
state or native API behavior of a particular user's running Chrome profile.

References:

- [Chrome management API](https://developer.chrome.com/docs/extensions/reference/api/management)
- [Optional permissions](https://developer.chrome.com/docs/extensions/reference/api/permissions)

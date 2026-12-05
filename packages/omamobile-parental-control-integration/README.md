<!-- SPDX-License-Identifier: MIT -->
# Omamobile Parental Control integration

This package provides the privileged local app filter for the HomeNet Parental
Control application. The helper is a one-shot process. It starts with the
filter off and does not change Screen Time, sign-in or enrollment.

The application invokes `/usr/bin/pkexec /usr/libexec/omamobile-parental-control
VERB`. The action is available to an active local session. The helper requires
root and reads one UTF-8 JSON object from standard input. Close standard input
after writing the request. It returns one JSON object on standard output. Treat
either a nonzero process exit or an `error` response as failure.

| Verb | Request | Success response |
| --- | --- | --- |
| `status` | `{}` | `{"initialized":false}` or `{"initialized":true}` |
| `unlock` | `{"pin":…}` | `{"enabled":…,"allowed":[…],"apps":[…]}` |
| `apply` | `{"pin":…,"allowed":[…]}` | `{"ok":true}` |
| `disable` | `{"pin":…}` | `{"ok":true}` |
| `change-pin` | `{"pin":…,"new_pin":…}` | `{"ok":true}` |

An installed app is returned as `{"id":…,"name":…,"icon":…,"suggested":…}`.
The `allowed` list contains up to 256 unique IDs from trusted graphical desktop
files. Each ID is an ASCII flat filename ending in `.desktop`. An empty list
enables a filter showing just the management application. The management app
is always available and its ID is omitted from the saved choices. Disable
keeps the last selected IDs for a future Apply.

An administrator sets or recovers the PIN through the separate `set-up` command
of `/usr/libexec/omamobile-parental-control-admin` with a `{"new_pin":…}`
request. Use the application's administrator authorization prompt or an
authenticated root maintenance session. Setup does not enable a filter. PINs
are 6–12 ASCII digits and travel only through standard input. The helper saves
a salted scrypt verifier with persistent attempt limits. The fifth incorrect
attempt starts a 30-second delay. Further failed attempts after the delay
increase the delay up to one hour. A successful verification or administrator
recovery clears the attempt count.

`invalid-pin`, `rate-limited`, `not-configured`, `invalid-request`,
`invalid-app`, `not-authorized`, `inventory-unavailable`,
`launcher-unavailable`, and `unavailable` are the response error codes. The
helper reads app metadata only from trusted files under
`/usr/share/applications`.

The private credential and lock files use mode 0600. The launcher reads the
separate root-owned atomic state at
`/var/lib/omamobile-parental-control/launcher.json`. Apply and Disable check the
installed managed launcher against its root-owned receipt before writing.
Success confirms the policy is saved. The running shell picks up the file
through its watcher. This helper does not receive an acknowledgment from the
running shell.

Run the offline regression tests with `test/all`. The package installs no
listener or service and runs no setup on install.

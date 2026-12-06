<!-- SPDX-License-Identifier: MIT -->
# Omamobile Parental Control integration

This package provides the privileged app filter and local bedtime policy for
the HomeNet Parental Control application. The helper is a one-shot process.
Both controls start off. Bedtime enforcement requires a qualified lock overlay.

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
| `get-app-time-limits` | `{"pin":…}` | `{"account":…,"limits":{…},"timezone":…,"available":…,"visible":…,"managedByConfigMap":…}` |
| `set-app-time-limits` | `{"pin":…,"previous":{…},"limits":{…}}` | `{"ok":true}` |
| `get-bedtime` | `{"pin":…}` | `{"bedtime":{"version":1,"enabled":…, "start":…, "end":…, "timezone":…},"available":…}` |
| `set-bedtime` | `{"pin":…, "enabled":…, "start":…, "end":…}` | `{"ok":true}` |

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

The separate root-only `initialize` verb accepts the same request and returns
`{"ok":true,"created":…}`. It is available through the administrator helper in
an authenticated root maintenance session. It preserves an existing credential.

Bedtime defaults to `22:30`–`06:00` in `America/Los_Angeles` and is disabled
until enabled. `set-bedtime` uses two distinct `HH:MM` times. Bedtime has a
separate root-owned `/var/lib/omamobile-parental-control/bedtime.json` state file.

`invalid-pin`, `rate-limited`, `not-configured`, `invalid-request`,
`invalid-app`, `not-authorized`, `inventory-unavailable`,
`launcher-unavailable`, and `unavailable` are the response error codes. The
helper reads app metadata only from trusted files under
`/usr/share/applications`.

Daily app limits live in the root-owned `/etc/omamobile/parent-ui-policy.json`.
`get-app-time-limits` returns the active local caller's account and its mapping
of desktop IDs to positive daily minutes. An integer zero means unlimited; the maximum is 1440 minutes per civil day. It uses the same parent PIN
as Apply. Save the mapping returned by Get in `previous`, then pass the edited
mapping in `limits`. Zero or omission removes a visible app's limit. The UI
shows the effective `visible` desktop IDs (the intersection of the local and
owner selections), or all eligible apps if `visible` is null. A hidden app's
saved positive value stays in the mapping, dormant until it is visible. An
edit to a now-hidden entry is rejected as stale. The write serializes
with other shared-policy writers on `.parent-ui-policy.lock`; it preserves
other users and sections and returns `app-limits-changed` on conflicting edits.
The account comes from pkexec. A caller cannot supply another username. The
Phone and Parental Control desktop entries remain available. A ConfigMap-owned
section (`appTimeLimitsSource: "configMap"`) can be viewed locally; editing it
returns `app-limits-managed`.

For example, a local policy for the login `student` can include:

```json
{
  "version": 1,
  "locked": false,
  "appTimeLimits": {
    "version": 1,
    "timezone": "America/Los_Angeles",
    "accounts": {"student": {"tiktok-omarchy-preview.desktop": 30}}
  }
}
```

Install the matching `omamobile-parental-app-time` package for enforcement. An
existing managed launcher overlay also needs the updated schema reader. The
helper reports `available: false` and rejects adding limits when these are
missing. Refresh the existing sleep watcher as part of the package upgrade;
the next authenticated daily session also uses the new watcher.

The private credential and lock files use mode 0600. The launcher reads the
separate root-owned atomic state at
`/var/lib/omamobile-parental-control/launcher.json`. Apply and Disable check the
installed managed launcher against its root-owned receipt before writing.
Success confirms the policy is saved. The running shell picks up the file
through its watcher. This helper does not receive an acknowledgment from the
running shell.

Run the offline regression tests with `test/all`. The package installs no
listener or service and runs no setup on install.

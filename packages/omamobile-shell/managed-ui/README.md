<!-- SPDX-License-Identifier: MIT -->
# Optional managed shell UI

The managed UI is an opt-in overlay for an existing Omarchy Mobile session.
The regular shell package installs the ordinary Mobile plugins. A managed
image or administrator installs the separately prepared overlay to activate
the policy reader and checks in the shell and Mobile plugins.

The patches in `ui-patches/` target Omarchy 4.5.0 with Mobile Shell 0.2.132.
They cover Mobile Home and widget hosts, Quick
Settings, Launcher, Voice, and the shared Omarchy shell, plugin registry, app
library, background, and notifications. The builder checks the original files
against `ui-patches/qualified-baseline.json` before applying the patches.

From the Mobile checkout, build from a captured baseline tree containing the
original `usr/share` paths.

```sh
python3 packages/omamobile-shell/managed-ui/managed-ui.py build \
    --baseline /path/to/vendor-tree --output /path/to/managed-ui.json
```

### Parent policy

Pass `--policy /path/to/parent-ui-policy.json` to include an initial policy
in the bundle. The shell reads the root-owned policy at
`/etc/omamobile/parent-ui-policy.json`. A bundle starts with `locked: true`.
The shell watches the installed file for changes. Setting `locked` to
`false` restores the ordinary shell controls and the user's tile layout.

For example, this policy keeps the mobile-data switch usable, shows a
parent-management message when someone tries to open its details, adds the
torch, and hides Bluetooth:

```json
{
  "version": 1,
  "locked": true,
  "omamobile.quicksettings": {
    "tiles": {
      "mobile-data": {"toggle": "allow", "details": "block"},
      "torch": {"toggle": "allow"},
      "bluetooth": {"toggle": "hide"}
    }
  }
}
```

Each tile accepts a `toggle` mode for its main action. `allow` runs the
normal action when the device supports it. `block` keeps the control visible
and displays the management message when pressed. `hide` removes the tile
from the managed panel. A tile can also have a separate `details` action
if it provides an arrow or long-press destination.

| Supported actions | Tile IDs |
| --- | --- |
| `toggle`, `details` | `wifi`, `bluetooth`, `mobile-data`, `hotspot`, `dark-theme`, `dictation` |
| `toggle` | `airplane`, `dnd`, `torch`, `rotation-lock`, `location`, `nfc`, `battery-saver`, `night-light`, `stay-awake`, `mic`, `screenshot`, `screen-record`, `fingerprint`, `keyboard`, `clipboard` |

Omitted actions use the managed defaults. Wi-Fi and Bluetooth allow both
actions, mobile data allows its main switch, and the remaining controls are
hidden. Independent destination policies still apply when a tile launches
another part of the shell. Existing policies containing only `version` and
`locked` keep those defaults. The earlier `omamobile.quicksettings.mobileData`
spelling is also accepted as an alternative to `tiles["mobile-data"]`.

The same file can also contain `allowedDesktopIds`,
or the builder can take one `--allow-desktop-id` per application. An image
builder can supply its existing desktop allowlist along with a tile-only policy.
A policy that supplies a conflicting allowlist is rejected during the build.

### Screen Time on an enrolled phone

The same root-owned JSON file holds the schedule for the native lock screen,
PIN and fingerprint checks. This example allows one app, hides the mobile
network details and enables bedtime in the same file. Use the enrolled device
ID and the system desktop IDs for the phone.

```json
{
  "version": 1,
  "locked": true,
  "allowedDesktopIds": ["org.omamobile.Phone.desktop"],
  "omamobile.quicksettings": {"tiles": {"mobile-data": {"details": "hide"}}},
  "screenTime": {
    "version": 1,
    "device": "example-phone",
    "revision": 1,
    "enabled": true,
    "timezone": "America/Los_Angeles",
    "blockedWindow": {"start": "22:30", "end": "07:00"},
    "override": null
  }
}
```

`screenTime.enabled` controls bedtime enforcement. With `false`, ordinary
credentials can unlock the phone at any time. The top-level `locked` switch
independently controls Shell restrictions. UI-only installations can omit
`screenTime`. On an enrolled phone, a missing or invalid schedule keeps the
lock closed.

The image builder can seed the schedule. On enrolled phones the Screen Time
helper validates the device, revision, schedule and any time-limited grant.
Subsequent syncs update just `screenTime` in this file. Installing or rolling
back the UI overlay preserves the live schedule and grants.

The optional `appTimeLimits` section in this same file records daily foreground
limits by local login and desktop ID. The [Parental Control helper](../../omamobile-parental-control-integration/README.md)
validates the section's timezone and minute values. A controller can mark it
with `"appTimeLimitsSource": "configMap"`; the local parental UI then shows the
limits read-only. Overlay installation and rollback preserve both fields.

The managed drawer, home page and application library also honor the
child phone's optional launcher selection. The read-only probe and exact
system-file launch check ship in `omamobile-omarchy` 0.1.51.10. Install the
matching package and generated refresh command with this overlay. The
Parental Control tile uses the trusted system desktop file even when the
child selection is empty. See the
[managed launcher](../../omamobile-omarchy/managed-launcher/README.md).

To run the policy and native handler regressions against a generated bundle,
use the package's tests from the Mobile checkout.

```sh
OMAMOBILE_MANAGED_UI_BUNDLE=/path/to/managed-ui.json \
  node --test packages/omamobile-shell/test/managed-tiles/*.test.mjs
```

HomeNet supplies its profile, deployment and integration tests separately.
Its host command calls this builder against the pinned Mobile checkout. To
qualify native behavior against a bundle directly, run this tool's `test`
command with `--test-root` set to HomeNet's `omarch-phone` directory.

The standalone `managed-ui.py` accompanies the bundle to the target. It
verifies original hashes with the affected shell stopped, saves root-only
original files, and installs the prepared bytes. The installed helper can
report state and roll back the overlay. The package preflight keeps the
managed shell active until the original files are restored and a replacement
bundle is qualified.

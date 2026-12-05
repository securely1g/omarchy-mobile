# Managed launcher visibility

A signed-image builder calls `visibility.entries` with its initial desktop
IDs and package inventory. The function prepares XDG overrides and root-owned
refresh defaults. The original package launchers and stock refresh templates
stay available as trusted sources.

During provisioning, call `visibility.patched_refresh` on the stock
`/usr/bin/omarchy-refresh-applications` and install the returned bytes. The
builder accepts the exact Omarchy 4.5.0 scripts in its two test fixtures.
The 403-byte phone fixture comes from `usr/bin/omarchy-refresh-applications`
in the signed November `omarchy-4.5.0-3-aarch64.pkg.tar.zst` (package
SHA-256 `d367067c1e35d6e99f7cd921e0a55ec6e46cb0d2bc681b1a4b39254c8c0416e7`).
The 524-byte fixture includes the upstream mise setup step.
It embeds the Python refresh code in that command, so the image
receipt covers the code that runs at login. On ordinary systems the stock
launcher copies and database update still run, along with the optional terminal
entry and any mise setup supplied by the input script.

## Application policy

An enrolled image with the child-phone Parental Control app also reads
`/var/lib/omamobile-parental-control/launcher.json`. A version 1 document
contains `enabled` and a list of canonical desktop IDs in `allowed`.
An enabled selection can narrow the image policy. A missing file or a
disabled selection leaves the image policy in force. An unreadable, invalid
or untrusted existing file makes the selection empty. The package-owned
`org.homenet.ParentalControl.desktop` stays available for recovery, including
when a local override hides the app or supplies a different command.

The managed Shell watches the public file and refreshes desktop entries in
the signed-in account after a change. Its drawer and pinned home icons also
apply the selection directly. The ordinary user process rechecks the file
and the image policy before starting an approved system desktop entry. These
hooks cover the managed launcher and its XDG refresh. An ordinary stock
Shell requires the managed overlay before it can enforce this selection.

On an enrolled image, set `allowedDesktopIds` in the root-owned
`/etc/omamobile/parent-ui-policy.json` used by the Shell. An example that
allows two installed apps follows.

```json
{
  "version": 1,
  "locked": true,
  "allowedDesktopIds": ["org.example.Phone.desktop", "org.example.Music.desktop"]
}
```

The next `omarchy-refresh-applications` validates the entire document using
the installed Shell policy helper. It applies the current IDs to the daily
account, including additions and removals. Each approved launch command comes
from that exact root-owned file in `/usr/share/applications`. The refresh
rejects missing packages, terminal applications and desktop-specific entries.
A malformed document or untrusted allowed entry masks the enrolled account's
known launchers and returns an error. A subsequent valid refresh restores the
allowed entries.

When the UI is explicitly unlocked, or an older policy omits the app list, the
refresh reapplies the enrolled image's original launcher defaults and masks.
The image and its managed launcher directory are installed independently of a
temporary Shell unlock. An old launcher-only installation can still use its
defaults until it enrolls the managed UI. After UI enrollment, deleting the
parent policy causes the refresh to fail closed.

Run `python3 -B -m unittest discover -s packages/omamobile-omarchy/managed-launcher/tests`
to exercise the stock and managed refresh paths on Omarchy 4.5.0 and verify
that changing even one byte of the stock refresh command makes the build fail.

# Managed launcher visibility

A signed-image builder calls `visibility.entries` with its initial desktop
IDs and package inventory. The function prepares XDG overrides and root-owned
refresh defaults. The original package launchers and stock refresh templates
stay available as trusted sources.

During provisioning, call `visibility.patched_refresh` on the stock
`/usr/bin/omarchy-refresh-applications` and install the returned bytes. The
builder checks the original command against its Omarchy 4.5.0 hash.
It embeds the Python refresh code in that command, so the image
receipt covers the code that runs at login. On ordinary systems the stock
launcher copies, optional terminal entry, database update and mise setup still run.

## Application policy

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

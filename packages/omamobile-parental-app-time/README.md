# Daily time for phone applications

This optional phone package extends the existing graphical session sleep watcher on a managed Pixel. The stock sleep process remains the unit's main process and handles suspend and wake. An auxiliary process in the same unit observes the signed-in local Wayland account when that account has visible applications with positive daily limits. The integration package supplies the validated shared policy at `/etc/omamobile/parent-ui-policy.json`. Each limit is named by account and system desktop ID. Zero or an omitted limit allows unlimited use. A hidden application keeps its saved limit and same-day usage while metering is paused.

Build the package with the native Mobile package builder on P330. Install it with `omamobile-parental-control-integration` version 1.2.0 or later. For an existing login reload the graphical user's service definitions and restart the existing watcher. A new graphical login picks up the packaged drop-in automatically.

```sh
systemctl --user daemon-reload
systemctl --user restart omamobile-sleepd.service
```

The observer samples the foreground Hyprland client about every two seconds. It matches canonical system desktop IDs and their declared window classes using the phone launcher's own class rules. It checks the focused window's monitor, backlight where present, and native screen lock. A foreground interval is charged to the previously observed app, to the precision of the sampling interval. Suspend, loss of the graphical session, and long observation gaps do not accrue use. Monotonic elapsed time is split at midnight in the policy timezone. The private ledger retains cumulative totals through an app or OS restart. Removing or raising a limit takes effect on a fresh policy read. Previously accumulated use for the day is retained if the limit is restored.

At exhaustion the compositor closes the app's window, including a window opened again through another launcher. The native home screen, drawer and managed launcher read the local allowance before spawning or focusing an app. They load the packaged meter in their existing Python process. The same check is available to a daily user as `/usr/lib/omamobile/parental-app-time/meter.py can-launch DESKTOP_ID`. Exit zero permits the launch. A positive limit requires a current, own-account availability snapshot. The observer never sends a process signal to an application. Phone and Parental Control are reserved recovery entries. This controls identifiable installed applications on the ordinary phone desktop. Browser tabs do not have separate app identities.

The no-argument privilege helper checks the calling UID against the active local Wayland seat. It derives credit from the system clock and observes the compositor as the daily account with dropped privileges. Its root-owned ledger stores per-app, per-day totals under `/var/lib/omamobile-parental-app-time`. The root-only database is separate from the parental settings. A per-UID ACL allows the launcher to read only that account's current availability from `/run/omamobile-parental-app-time`. The observer collects no page titles, URLs or content.

Run `packages/omamobile-parental-app-time/test/all` for the accounting and compositor tests. On a disposable graphical VM with signed packages, apply a one-minute limit, exercise active and background use, turn the display off, exhaust the remaining allowance, and try to reopen the app. Raising or clearing the limit should make it available again. A fresh login should keep the accumulated total for the current day.

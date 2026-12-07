# Local bedtime on an ordinary phone

This optional package adds the parental bedtime check to an ordinary Omarchy 4.5.0-3 lock. Installing the package places the guard tool and qualified overlay on disk. Activating the overlay is a separate maintenance operation. A missing local policy leaves the schedule inactive. A malformed policy prevents unlock until repaired. Device unlock still requires the usual credential when bedtime ends.

The local parent app owns `/var/lib/omamobile-parental-control/bedtime.json`. Its PIN-authenticated settings operation supplies a root-owned file with mode 0644. A daily window such as 22:30–06:00 includes its start and excludes its end in the chosen IANA timezone. The reader checks the current policy on every password or fingerprint attempt and when the running lock asks for authorization. The lock reevaluates on policy and clock changes and at its next boundary. This package does not take ownership of a managed Screen Time schedule or remote allowance. Activation refuses an existing managed enrollment or installed guard.

## Build the package

Use Omamobile Shell 0.2.158.12 or later. The installer verifies the qualified lock and PAM file hashes before activating the overlay.

Start with a qualified ordinary ARM image and an isolated checkout. From the checkout root, stage the eight QML and PAM files in the ignored `prebuilt` directory and test the result.

```sh
packages/omamobile-parental-bedtime/stage --rootfs "$ORDINARY_ARM_IMAGE"
packages/omamobile-parental-bedtime/test/all
tools/build-packages packages/omamobile-parental-bedtime
```

The offline staging step reads the ext4 file with debugfs. It verifies both original lock files and both PAM files, applies this fork's managed lock authentication and wake logic to the qualified originals and selects the independent bedtime reader. The package build checks the entire result against `overlay.sha256`. Use the normal fork package signature and repository verification for the resulting archive. The independent launcher package and overlay retain their existing package versions.

## Activate and verify

Use the administrator maintenance session on a device with the ordinary launcher kit and the companion parental helper already installed. Close the affected Quickshell and stop its session service before changing lock files. Install the signed bedtime package, then run as root.

```sh
python3 -I /usr/lib/omamobile-parental-bedtime/guard.py install
python3 -I /usr/lib/omamobile-parental-bedtime/guard.py status
```

Status must report both `installed` and `compatible` true. Restart the graphical session. Verify the standard device lock and PIN before enabling a schedule in Parental Control. For time-bound qualification, enable a nearby test window through an authenticated parent session and observe the active screen lock at the start. Confirm that both the public PAM entry points and the shell refuse unlock during bedtime, and that expiry permits the next normal credential. Repeat after cold boot with the parent app closed. Use a maintenance account for recovery if a credential cannot unlock the device.

## Remove or recover

Disable local bedtime through the parent app, stop the affected shell, then run the following command before removing or upgrading covered packages.

```sh
python3 -I /usr/lib/omamobile-parental-bedtime/guard.py rollback
```

After an interrupted transaction, keep the shell stopped and run `guard.py recover` from the same installed path. The private receipt and verified backups bind recovery to the original files. Keep the package installed through recovery. Restart the normal graphical session and verify the standard lock afterward.

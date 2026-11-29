# Managed launcher visibility

A signed-image builder can use `visibility.entries` to prepare XDG overrides from a deployment's allowed desktop IDs. Allowed commands come from the corresponding system package. The planner returns local and per-account entries plus the defaults to use during login refresh. It leaves the packaged application files and stock refresh templates intact.

For a managed image, apply `visibility.patched_refresh` to the stock `/usr/bin/omarchy-refresh-applications` and install the returned command. The patch recognizes the two qualified Omarchy baselines. It restores root-owned managed defaults when the image profile is present. Ordinary installations use Omarchy's stock defaults. The builder owns the policy values, installs the generated files and verifies their hashes.

Run `python3 -B -m unittest discover -s packages/omamobile-omarchy/managed-launcher/tests` to verify both refresh paths.

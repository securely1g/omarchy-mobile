<!-- SPDX-License-Identifier: MIT -->
# Optional managed shell UI

The managed UI is an opt-in overlay for an existing Omarchy Mobile session.
The regular shell package installs the ordinary Mobile plugins. A managed
image or administrator installs the separately prepared overlay to activate
the policy reader and checks in the shell and Mobile plugins.

The patch sets target Omarchy 4.0.6 with Mobile Shell 0.2.107 and Omarchy 4.5.0
with Mobile Shell 0.2.132. This includes Mobile Home and widget hosts, Quick
Settings, Launcher, Voice, and the shared Omarchy shell, plugin registry, app
library, background, and notifications. Bundle creation selects the exact
recorded original-file hashes and applies patches in a private staging tree.

From the Mobile checkout, build from a captured baseline tree containing the
original `usr/share` paths.

```sh
python3 packages/omamobile-shell/managed-ui/managed-ui.py build \
    --baseline /path/to/vendor-tree --output /path/to/managed-ui.json
```

For the November baseline, pass `--allow-desktop-id` for each application in
the deployment's allowlist. The root-owned policy declares the lock state and
optional desktop IDs. When the installed policy loads as explicitly unlocked,
the ordinary shell controls are available.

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

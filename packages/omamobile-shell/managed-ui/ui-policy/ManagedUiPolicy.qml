// SPDX-License-Identifier: MIT
import QtQml
import Quickshell.Io
import "Policy.js" as Policy

QtObject {
  id: policy

  // No profile, environment, or IPC path override. Install the policy before
  // loading these hooks; a missing document intentionally stays restrictive.
  readonly property string policyPath: "/etc/omamobile/parent-ui-policy.json"
  property var snapshot: ({ valid: false, locked: true, reason: "Loading parent UI policy" })
  readonly property bool locked: snapshot.locked === true
  readonly property bool valid: snapshot.valid === true
  readonly property string reason: String(snapshot.reason || "")
  readonly property bool applicationAllowlistActive: locked && (!valid || Array.isArray(snapshot.allowedDesktopIds))

  function applicationFile(id) {
    return applicationAllowlistActive && valid ? Policy.systemDesktopFile(id, snapshot.allowedDesktopIds) : ""
  }
  function allowsApplication(id) {
    if (applicationAllowlistActive) return applicationFile(id) !== ""
    return !locked || Policy.allowsApplication(id)
  }
  function allowsPlugin(id, manifest) { return !locked || Policy.allowsPlugin(id, manifest) }
  function allowsSurface(id, payload) { return !locked || Policy.allowsSurface(id, payload) }
  function allowsCall(id, method) { return !locked || Policy.allowsCall(id, method) }

  property FileView document: FileView {
    path: policy.policyPath
    watchChanges: true
    printErrors: false
    onFileChanged: reload()
    onLoaded: policy.snapshot = Policy.parse(text())
    onLoadFailed: policy.snapshot = ({ valid: false, locked: true, reason: "Parent UI policy could not be loaded" })
  }
}

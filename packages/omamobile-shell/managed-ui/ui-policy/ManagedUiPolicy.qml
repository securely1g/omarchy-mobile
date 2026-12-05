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
  readonly property var launcherAllowed: LauncherPolicy.allowed
  readonly property var adminEntry: LauncherPolicy.adminInstalled ? LauncherPolicy.adminEntry : null
  readonly property bool filterApplications: applicationAllowlistActive || launcherAllowed !== null

  function isAdminId(id) {
    return Policy.systemDesktopFile(id, [LauncherPolicy.adminId]) !== ""
  }

  function applicationFile(id) {
    if (isAdminId(id)) return adminEntry ? "/usr/share/applications/" + LauncherPolicy.adminId : ""
    if (launcherAllowed !== null) {
      var path = Policy.systemDesktopFile(id, launcherAllowed)
      if (!path || !valid || (locked && !applicationAllowlistActive && !Policy.allowsApplication(id))) return ""
      if (applicationAllowlistActive && !Policy.systemDesktopFile(id, snapshot.allowedDesktopIds)) return ""
      return path
    }
    return applicationAllowlistActive && valid ? Policy.systemDesktopFile(id, snapshot.allowedDesktopIds) : ""
  }
  function allowsApplication(id) {
    if (isAdminId(id) || filterApplications) return applicationFile(id) !== ""
    return !locked || Policy.allowsApplication(id)
  }
  function actionMode(group, action) { return Policy.actionMode(snapshot, group, action) }
  function allowsEquivalentTileAction(id, action) { return Policy.allowsEquivalentTileAction(snapshot, id, action) }
  readonly property string networkDetails: Policy.actionMode(snapshot, "mobileData", "details")
  readonly property string mobileDataToggle: Policy.actionMode(snapshot, "mobileData", "toggle")
  function allowsPlugin(id, manifest) {
    if (locked && id === "omamobile.mobilenetwork")
      return networkDetails === "allow" && !!manifest &&
        String(manifest.__sourceDir || "").replace(/\/$/, "") === "/usr/share/omamobile/shell/plugins/omamobile.mobilenetwork"
    return !locked || Policy.allowsPlugin(id, manifest)
  }
  function allowsSurface(id, payload) {
    if (id === "omarchy.clipboard" && !allowsEquivalentTileAction("clipboard", "toggle")) return false
    if (id === "omamobile.voice" && !allowsEquivalentTileAction("dictation", "toggle")) {
      var voicePage
      try { voicePage = JSON.parse(payload || "{}").page } catch (error) { return false }
      if (voicePage !== "settings") return false
    }
    if (locked && id === "omamobile.mobilenetwork") return networkDetails === "allow"
    if (locked && id === "omamobile.quicksettings") {
      var page
      try { page = JSON.parse(payload || "{}").page } catch (error) { return false }
      if (page === "wifi" || page === "bluetooth") return actionMode(page, "details") === "allow"
    }
    return !locked || Policy.allowsSurface(id, payload)
  }
  function allowsCall(id, method) {
    if (id === "omarchy.clipboard" && ["open", "toggle"].indexOf(method) >= 0
        && !allowsEquivalentTileAction("clipboard", "toggle")) return false
    if (id === "omamobile.keyboard" && ["showKeyboard", "hideKeyboard", "toggleKeyboard", "setVisible"].indexOf(method) >= 0
        && !allowsEquivalentTileAction("keyboard", "toggle")) return false
    return !locked || Policy.allowsCall(id, method)
  }

  property FileView document: FileView {
    path: policy.policyPath
    watchChanges: true
    printErrors: false
    onFileChanged: reload()
    onLoaded: policy.snapshot = Policy.parse(text())
    onLoadFailed: policy.snapshot = ({ valid: false, locked: true, reason: "Parent UI policy could not be loaded" })
  }
}

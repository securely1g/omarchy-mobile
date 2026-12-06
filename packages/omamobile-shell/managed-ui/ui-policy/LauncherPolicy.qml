// SPDX-License-Identifier: MIT
pragma Singleton
import QtQml
import Quickshell.Io

QtObject {
  id: policy
  // Null means the independent restriction is inactive. Start closed until
  // the read-only probe has checked ownership, mode and the complete schema.
  property var allowed: []
  property bool adminInstalled: false
  readonly property string adminId: "org.homenet.ParentalControl.desktop"
  readonly property var adminEntry: ({ id: "org.homenet.ParentalControl", name: "Parental Control", icon: "preferences-system-privacy" })
  property bool queued: false
  property bool refreshNeeded: false
  property bool firstRead: true

  function readPolicy(refreshEntries) {
    if (refreshEntries) {
      allowed = []
      refreshNeeded = true
    }
    if (probe.running) queued = true
    else probe.running = true
  }
  Component.onCompleted: readPolicy(false)

  property FileView stateFile: FileView {
    path: "/var/lib/omamobile-parental-control/launcher.json"
    watchChanges: true
    preload: false
    printErrors: false
    onFileChanged: policy.readPolicy(true)
  }
  property FileView adminFile: FileView {
    path: "/usr/share/applications/" + policy.adminId
    watchChanges: true
    preload: false
    printErrors: false
    onFileChanged: { policy.stateFile.reload(); policy.readPolicy(true) }
  }
  property Process probe: Process {
    command: ["/usr/bin/python3", "-I", "/usr/share/omamobile/omarchy/managed-launcher/refresh.py", "--launcher-status"]
    stdout: StdioCollector {
      onStreamFinished: {
        try {
          var result = JSON.parse(text)
          policy.allowed = result.allowed === null || Array.isArray(result.allowed) ? result.allowed : []
          policy.adminInstalled = result.adminInstalled === true
          if (policy.firstRead && (policy.adminInstalled || policy.allowed !== null)) policy.refreshNeeded = true
        } catch (error) { policy.allowed = [] }
        policy.firstRead = false
      }
    }
    onExited: {
      if (policy.queued) {
        policy.queued = false
        Qt.callLater(function() { policy.readPolicy(false) })
      } else if (policy.refreshNeeded && !refresh.running) {
        policy.refreshNeeded = false
        refresh.running = true
      }
    }
  }
  property Process refresh: Process {
    command: ["/usr/bin/omarchy-refresh-applications"]
    onExited: if (policy.refreshNeeded) Qt.callLater(function() { policy.readPolicy(false) })
  }
}

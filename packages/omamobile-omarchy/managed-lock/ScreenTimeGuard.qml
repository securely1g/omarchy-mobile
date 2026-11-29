// SPDX-License-Identifier: MIT
import QtQuick
import Quickshell.Io
import "ScreenTimeDecision.js" as Decision

// This is part of the existing lock process, not a separate phone service.
Item {
  id: root
  property bool configured: false
  property bool blocked: true
  property string message: "Checking bedtime policy…"
  property string policySha256: ""
  property double revision: 0
  property double evaluatedAt: 0
  property double validUntil: 0
  property double refreshAfter: 0
  property double nextRefresh: 0
  property int generation: 0
  property int pendingUnlock: -1
  property int checkingGeneration: -1
  property int checkingUnlock: -1
  property double startedAt: 0
  property double lastTick: Date.now()
  property var clockSample: null
  property bool checkOutstanding: false
  property bool readerStarted: false
  property double requestNumber: 0
  property bool rerun: false

  signal credentialsInvalidated()
  signal decisionApplied(bool denied)
  signal unlockAllowed(int token)

  function allowedNow() {
    return Decision.fresh(configured, blocked, evaluatedAt, validUntil, Date.now())
  }

  function invalidate(text) {
    generation += 1
    pendingUnlock = -1
    configured = false
    blocked = true
    evaluatedAt = 0
    validUntil = 0
    refreshAfter = 0
    nextRefresh = Date.now() + 5000
    message = text || "Bedtime policy unavailable. Ask your parent for help."
    credentialsInvalidated()
    decisionApplied(true)
  }

  function refresh() {
    // Importing Python can outlast a decision on a cold phone. Keep the lock
    // closed while the reader starts. Its readiness grants no permission.
    if (!readerStarted) {
      if (!readerStartup.running) {
        readerStartup.restart()
        policyCheck.running = true
      }
      return
    }
    if (checkOutstanding) {
      rerun = true
      return
    }
    rerun = false
    checkingGeneration = generation
    checkingUnlock = pendingUnlock
    startedAt = Date.now()
    nextRefresh = startedAt + 2500
    checkOutstanding = true
    watchdog.restart()
    requestNumber += 1
    policyCheck.write(String(requestNumber) + "\n")
  }

  function readerLine(line) {
    if (line === "ready" && readerStartup.running && !readerStarted && !checkOutstanding) {
      readerStartup.stop()
      readerStarted = true
      refresh()
      return
    }
    // Accept exactly the outstanding request. An earlier response cannot
    // authorize a new unlock, even if both requests start in the same tick.
    var tab = line.indexOf("\t")
    if (!checkOutstanding || tab < 1 || line.slice(0, tab) !== String(requestNumber)) {
      timeout()
      return
    }
    complete(0, line.slice(tab + 1))
  }

  function readerExited() {
    readerStarted = false
    readerStartup.stop()
    checkOutstanding = false
    watchdog.stop()
    invalidate()
  }

  function requestUnlock(token) {
    if (!readerStarted) {
      invalidate()
      refresh()
      return
    }
    // Never reuse a periodic check that began before credential success.
    generation += 1
    pendingUnlock = token
    refresh()
  }

  function complete(code, text) {
    if (!checkOutstanding) return
    checkOutstanding = false
    watchdog.stop()
    if (checkingGeneration !== generation) {
      Qt.callLater(refresh)
      return
    }
    enrollment.reload()
    var enrollmentText = enrollment.text()
    var expectedDevice = enrollment.loaded ? Decision.enrolledDevice(enrollmentText) : ""
    var decision = Decision.parse(String(text || ""), code, startedAt, Date.now(), expectedDevice)
    if (!decision) {
      // A whole-second boundary can overtake a healthy check. It grants
      // nothing; retry promptly, but do not manufacture a daytime lock on
      // every second. The last-good deadline below bounds this retry path.
      var candidate = Decision.parse(String(text || ""), code, startedAt, Date.now(), expectedDevice, true)
      var stale = candidate && candidate.validUntilMs <= Date.now()
        && Date.now() - startedAt < 2000
      if (stale && (!configured || Date.now() <= refreshAfter + 2000)) {
        Qt.callLater(refresh)
        return
      }
      invalidate()
    } else {
      var changed = policySha256.length > 0 && policySha256 !== decision.policySha256
      var tightened = decision.blocked && !blocked
      if (changed || tightened) {
        generation += 1
        pendingUnlock = -1
        credentialsInvalidated()
      }
      configured = true
      blocked = decision.blocked
      policySha256 = decision.policySha256
      revision = decision.revision
      evaluatedAt = decision.evaluatedMs
      validUntil = decision.validUntilMs
      refreshAfter = decision.refreshAfterMs
      nextRefresh = refreshAfter
      message = blocked ? "Bedtime. Your parent can allow more time." : ""
      var token = checkingUnlock
      var authorize = token >= 0 && pendingUnlock === token
        && checkingGeneration === generation && allowedNow()
      if (blocked || authorize) pendingUnlock = -1
      decisionApplied(blocked)
      // A signal handler above may invalidate the request or cross expiry.
      if (authorize && checkingGeneration === generation && allowedNow()) unlockAllowed(token)
    }
    if (rerun) Qt.callLater(refresh)
  }

  function timeout() {
    readerStarted = false
    readerStartup.stop()
    watchdog.stop()
    checkOutstanding = false
    invalidate()
    policyCheck.signal(9)
  }

  // A delayed Qt callback alone does not tell us whether Linux suspended.
  // Refresh both kernel files synchronously before accepting clock continuity.
  function clocksContinuous() {
    var previous = clockSample
    clockSample = null
    var before = Date.now()
    bootUptime.reload()
    var uptime = bootUptime.text()
    var after = Date.now()
    suspendCount.reload()
    var count = suspendCount.text().trim()
    if (!bootUptime.loaded || !suspendCount.loaded || !/^\d+$/.test(count)
        || !/^\d+\.\d+\s+\d+\.\d+\s*$/.test(uptime)
        || after < before || after - before > 250) return false
    var boot = Number(uptime.split(/\s+/)[0]) * 1000
    var offset = (before + after) / 2 - boot
    clockSample = { count: count, boot: boot, offset: offset }
    return previous !== null && previous.count === count && boot >= previous.boot
      && Math.abs(offset - previous.offset) <= 300
  }

  function tick() {
    var now = Date.now()
    var delayed = now - lastTick > 1500
    var resumed = now < lastTick || (delayed && !clocksContinuous())
    var overdue = configured && now > refreshAfter + 2000
    var delayedAuthorization = delayed && (pendingUnlock >= 0 || (configured && now >= refreshAfter))
    if (resumed || overdue || delayedAuthorization) {
      invalidate("Checking bedtime policy…")
      refresh()
    } else if (now >= nextRefresh) {
      refresh()
    }
    lastTick = now
  }

  FileView {
    id: enrollment
    path: "/etc/omamobile/parent-screen-enrollment.json"
    preload: false
    blockAllReads: true
    printErrors: false
  }
  FileView {
    id: bootUptime
    path: "/proc/uptime"
    preload: false
    blockAllReads: true
    printErrors: false
  }
  FileView {
    id: suspendCount
    path: "/sys/power/suspend_stats/success"
    preload: false
    blockAllReads: true
    printErrors: false
  }

  Process {
    id: policyCheck
    command: ["/usr/local/libexec/omarch-phone-screen-time", "status-stream"]
    stdinEnabled: true
    clearEnvironment: true
    environment: ({ "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8" })
    stdout: SplitParser { onRead: function(line) { root.readerLine(line) } }
    onExited: root.readerExited()
  }

  Timer {
    // No authorization can be requested until the private process is ready.
    id: readerStartup
    interval: 30000
    onTriggered: root.timeout()
  }

  Timer {
    id: watchdog
    interval: 2000
    onTriggered: root.timeout()
  }

  Timer {
    // The private policy reader sleeps between schedule deadlines (at most
    // 60 seconds), file changes, explicit wake and fresh unlock checks.
    interval: 500
    repeat: true
    running: true
    onTriggered: root.tick()
  }

  FileView {
    path: "/var/lib/omarch-phone-screen-time/policy.json"
    watchChanges: true
    printErrors: false
    onFileChanged: { root.invalidate("Checking bedtime policy…"); reload(); root.refresh() }
  }
  FileView {
    path: "/etc/omamobile/parent-screen-enrollment.json"
    watchChanges: true
    printErrors: false
    onFileChanged: { root.invalidate("Checking bedtime policy…"); reload(); root.refresh() }
  }
  Component.onCompleted: { clocksContinuous(); refresh() }
}

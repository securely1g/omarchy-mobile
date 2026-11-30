// SPDX-License-Identifier: MIT
// Exercise the production QML handlers with a modem that finishes starting
// while a Quick Settings probe is already running.
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const vm = require("node:vm")

function checkCellProbe(source) {
  const functions = ["refreshProbe", "cellStatusChanged", "requestCellProbe",
    "refreshPendingCellProbe", "scheduleCellProbeRetry"]
  const handlers = functions.map(name => {
    const match = source.match(new RegExp("^  function " + name + "\\([^\\n]*\\) \\{[\\s\\S]*?^  \\}", "m"))
    assert.ok(match, "Missing QML function " + name)
    return match[0]
  })
  const runningHandler = source.match(/^    onRunningChanged: (if \(!running && root\.cellProbePending\)[^\n]*)$/m)
  assert.ok(runningHandler, "Completing a probe must consider pending modem status")

  function fixture() {
    const scheduled = []
    let starts = 0
    let running = false
    const qml = vm.createContext({
      cellProbeKey: "",
      cellProbePending: false,
      actionProc: { running: false },
      actionQueue: [],
      probed: {},
      Qt: { callLater(fn) { scheduled.push(fn) } },
      cellProbeRetry: {
        remaining: 0,
        running: false,
        start() { this.running = true },
        stop() { this.running = false },
      },
      probeProc: {
        get running() { return running },
        set running(value) {
          if (value && !running) starts += 1
          running = value
        },
      },
    })
    qml.root = qml
    vm.runInContext(handlers.join("\n"), qml)
    return {
      qml,
      starts: () => starts,
      modem(state, tech, data, strength) {
        qml.cellStatusChanged(JSON.stringify({ modem: state !== "none", state, tech, data, strength }))
      },
      finish(data) {
        qml.probeProc.running = false
        qml.running = false
        vm.runInContext(runningHandler[1], qml)
        qml.probed = { data }
        qml.scheduleCellProbeRetry()
        for (const callback of scheduled.splice(0)) callback()
      },
    }
  }

  const late = fixture()
  late.qml.refreshProbe()
  late.modem("connected", "LTE", true, 40)
  assert.equal(late.starts(), 1, "An event must not start a concurrent probe")
  assert.equal(late.qml.cellProbePending, true, "An event during a busy probe must be retained")
  late.finish("none")
  assert.equal(late.starts(), 2, "LTE availability must trigger a new probe without UI input")
  late.finish("on")
  late.modem("connected", "LTE", true, 70)
  assert.equal(late.starts(), 2, "Signal-strength chatter must not refresh every tile")
  assert.equal(late.qml.cellProbeRetry.remaining, 0, "Stop retries once the data service is up")

  const bearer = fixture()
  bearer.modem("connected", "LTE", undefined, 40)
  bearer.finish("off")
  assert.equal(bearer.qml.cellProbeRetry.running, true)
  assert.equal(bearer.qml.cellProbeRetry.remaining, 5, "Allow a bounded wait for the data service")
  bearer.modem("none", "", false, -1)
  assert.equal(bearer.qml.cellProbeRetry.running, false)
  assert.equal(bearer.qml.cellProbeRetry.remaining, 0, "Cancel startup retries when the modem disappears")
}

module.exports = checkCellProbe
if (require.main === module) {
  const qml = path.join(__dirname, "../plugins/omamobile.quicksettings/QuickSettings.qml")
  checkCellProbe(fs.readFileSync(qml, "utf8"))
  console.log("ok - Quick Settings refreshes after late LTE registration")
}

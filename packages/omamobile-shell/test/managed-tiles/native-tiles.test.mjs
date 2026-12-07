// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import checkCellProbe from '../quicksettings-cell-probe.js'
import test from 'node:test'
import vm from 'node:vm'
import tilesModel from '../../plugins/omamobile.quicksettings/TilesModel.js'
import { baseline, source as read, loadPolicy, method } from './bundle.mjs'

const quickSettingsDir = 'omamobile/shell/plugins/omamobile.quicksettings/'
const quick = read(quickSettingsDir + 'QuickSettings.qml')
if (baseline === 'Omarchy 4.5.0 / mobile shell 0.2.158.8') {
  test('managed LTE tile refreshes after late registration', () => {
    checkCellProbe(quick)
  })
}

const control = read('omamobile/managed-ui/ManagedUiPolicy.qml')
const policy = loadPolicy(read('omamobile/managed-ui/Policy.js'))
const list = Array.from(tilesModel.CATALOG, entry => entry.id)
const detailTiles = ['wifi', 'bluetooth', 'mobile-data', 'hotspot', 'dark-theme', 'dictation']
const modes = ['allow', 'block', 'hide']
const parse = (section, locked = true) => policy.parse(JSON.stringify({ version: 1, locked, 'omamobile.quicksettings': section }))
const target = (tile, toggle, details) => parse({ tiles: { [tile]: { toggle, details } } })
const layoutExpression = quick.match(/readonly property var managedTiles: ([\s\S]*?)\n\s*property var userLayout:/)
assert.ok(layoutExpression, 'Expected a managed layout independent of the user layout')

function harness(parsed, available) {
  const calls = []
  const ctx = vm.createContext({ TilesModel: tilesModel, parentManaged: parsed.locked,
    backends: {}, calls, destinationAllowed: () => true, state: () => 'state', policyMessage: '',
    feedbackTimer: { restart: () => calls.push('feedback') },
    actionMode: (id, action) => policy.actionMode(parsed, id, action) })
  for (const id of list) {
    ctx.backends[id] = { available, toggle: () => calls.push(id + '.toggle') }
    if (detailTiles.includes(id)) ctx.backends[id].openDetails = () => calls.push(id + '.details')
  }
  vm.runInContext(['showManagedMessage', 'actionAllowed', 'toggleTile', 'openTileDetails'].map(k => method(quick, k)).join('\n'), ctx)
  ctx.root = ctx
  return ctx
}
test('Catalog keys and secondary action list agree with the native model and actual backend definitions', () => {
  assert.match(quick, /readonly property var layout: parentManaged \? managedTiles : userLayout/)
  assert.equal(list.length, 21)
  assert.deepEqual([...policy.tileIds], list)
  assert.deepEqual([...policy.detailTiles].sort(), [...detailTiles].sort())
  assert.equal((quick.match(/    function openDetails\(/g) || []).length, 6)
  assert.match(quick, /onClicked: if \(host\) host.toggleTile\(tileId\)/)
  assert.match(quick, /onDetailsRequested: if \(host\) host.openTileDetails\(tileId\)/)
})
for (const id of list) {
  for (const mode of modes) {
    test(id + ' body ' + mode + ' renders appropriately and dispatches via the shared handler', () => {
      const p = target(id, mode)
      assert.equal(p.valid, true)
      assert.equal(policy.actionMode(p, id, 'toggle'), mode)
      const layout = vm.runInContext(layoutExpression[1], harness(p, false))
      assert.equal(layout.includes(id), mode !== 'hide')
      for (const available of [true, false]) {
        const c = harness(p, available)
        assert.equal(c.toggleTile(id), mode === 'allow' ? (available ? 'state' : 'unavailable') : 'managed')
        assert.equal(c.calls.includes(id + '.toggle'), mode === 'allow' && available)
        assert.equal(c.policyMessage, mode === 'block' ? 'Managed by your parent' : '')
      }
    })
    if (detailTiles.includes(id)) {
      test(id + ' details ' + mode + ' independently gates dispatch', () => {
        for (const body of modes) {
          const p = target(id, body, mode)
          assert.equal(policy.actionMode(p, id, 'toggle'), body)
          for (const available of [true, false]) {
            const c = harness(p, available)
            const answer = c.openTileDetails(id)
            assert.equal(c.calls.includes(id + '.details'), mode === 'allow' && available)
            if (mode !== 'allow') assert.equal(answer, 'managed')
            if (mode === 'allow' && !available) assert.equal(answer, 'unavailable')
            assert.equal(c.policyMessage, mode === 'block' ? 'Managed by your parent' : '')
          }
        }
      })
    }
  }
}
test('Direct Wi-Fi, Bluetooth, cellular summon routes honor the same details modes', () => {
  const native = method(control, 'allowsSurface')
  for (const id of ['wifi', 'bluetooth', 'mobile-data']) for (const mode of modes) {
    const p = target(id, 'hide', mode)
    const ctx = vm.createContext({ locked: true, networkDetails: policy.actionMode(p, 'mobileData', 'details'),
      Policy: policy, allowsEquivalentTileAction: (i, a) => policy.allowsEquivalentTileAction(p, i, a), actionMode: (i, a) => policy.actionMode(p, i, a) })
    vm.runInContext(native, ctx)
    const plugin = id === 'mobile-data' ? 'omamobile.mobilenetwork' : 'omamobile.quicksettings'
    assert.equal(ctx.allowsSurface(plugin, JSON.stringify(id === 'mobile-data' ? {} : { page: id })), mode === 'allow')
    assert.equal(ctx.allowsSurface('omamobile.fingerprint', '{"page":"enroll"}'), false)
    assert.equal(ctx.allowsSurface('omamobile.voice', '{"page":"settings"}'), false)
  }
})
test('Both picker power switches feed the same body action, with restrictive hidden and block render paths', () => {
  for (const [id, file] of [['bluetooth', 'BluetoothPanel.qml'], ['wifi', 'WifiPanel.qml']]) {
    assert.ok(quick.includes('onPowerToggleRequested: root.toggleTile("' + id + '")'))
    const panel = read(quickSettingsDir + file)
    assert.match(panel, /visible: root.powerMode !== "hide"/)
    assert.match(panel, /root.powerToggleRequested\(\)/)
    assert.ok(panel.includes('root.policyMessage'))
    if (id === 'wifi') assert.doesNotMatch(panel, /Networking.wifiEnabled =/)
  }
})

function changingPolicy(initial) {
  let parsed = parse({ tiles: initial })
  return {
    actionMode: (id, a) => policy.actionMode(parsed, id, a),
    update(tiles) {
      parsed = parse({ tiles })
      assert.equal(parsed.valid, true)
    }
  }
}
const deferredTiles = ['dark-theme', 'night-light', 'stay-awake']
for (const denied of ['block', 'hide']) {
  test('Queued operations consult current ' + denied + ' policy, retain unrelated work and reprobe', () => {
    const control = changingPolicy(Object.fromEntries(deferredTiles.map(id => [id, { toggle: 'allow' }])))
    const later = [], probes = []
    const c = vm.createContext({
      actionMode: control.actionMode, TilesModel: tilesModel, actionQueue: [], optimistic: {},
      parentManaged: true, backends: Object.fromEntries(deferredTiles.map(id => [id, { available: true }])),
      actionProc: { running: true, command: null }, scriptPath: file => '/native/' + file,
      refreshProbe: () => probes.push('probe'), Qt: { callLater: work => later.push(work) }
    })
    vm.runInContext(['showManagedMessage', 'actionAllowed', 'setOptimistic', 'runTileAction', 'nextTileAction'].map(k => method(quick, k)).join('\n'), c)
    for (const id of deferredTiles)c.runTileAction(id, true)
    assert.equal(c.actionQueue.length, 3)
    assert.deepEqual({ ...c.optimistic }, { 'dark-theme': true, 'night-light': true, 'stay-awake': true })
    control.update({ 'dark-theme': { toggle: denied }, 'night-light': { toggle: denied }, 'stay-awake': { toggle: 'allow' } })
    c.actionProc.running = false
    c.nextTileAction()
    assert.equal(c.actionProc.command, null)
    assert.equal(c.actionProc.running, false)
    assert.equal(later.length, 1)
    later.shift()()
    assert.equal(c.actionProc.command, null)
    assert.equal(later.length, 1)
    later.shift()()
    assert.deepEqual([...c.actionProc.command], ['sh', '/native/tile-action.sh', 'stay-awake', 'on'])
    assert.equal(c.actionProc.running, true)
    assert.equal(c.actionQueue.length, 0)
    assert.equal(later.length, 0)
    c.actionProc.running = false
    c.nextTileAction()
    assert.deepEqual(probes, ['probe'])
  })
}
const screenshotSource = quick.slice(quick.indexOf('    id: screenshot\n'), quick.indexOf('  // Screen recording'))
const screenshotTimer = screenshotSource.match(/    id: screenshotLater\n[^\n]+\n    onTriggered: ([\s\S]*?)\n  }/)
assert.ok(screenshotTimer, 'screenshot timer handler')
for (const mode of modes) {
  test('Delayed screenshot uses ' + mode + ' at the instant its timer fires', () => {
    const control = changingPolicy({ screenshot: { toggle: 'allow' } })
    const calls = []
    const c = vm.createContext({
      actionMode: control.actionMode, TilesModel: tilesModel, backends: {}, state: () => 'state',
      root: { actionMode: control.actionMode, dismiss: () => calls.push('dismiss') },
      screenshotLater: { restart: () => calls.push('scheduled') },
      Quickshell: { execDetached: args => calls.push([...args]) }
    })
    vm.runInContext([method(quick, 'showManagedMessage'), method(quick, 'actionAllowed'), method(quick, 'toggleTile'),
      method(screenshotSource, 'toggle', '    '), 'function fire() {\n' + screenshotTimer[1] + '\n}'].join('\n'), c)
    c.backends.screenshot = { available: true, toggle: c.toggle }
    assert.equal(c.toggleTile('screenshot'), 'state')
    assert.deepEqual(calls, ['dismiss', 'scheduled'])
    control.update({ screenshot: { toggle: mode } })
    c.fire()
    assert.deepEqual(calls, mode === 'allow' ? ['dismiss', 'scheduled', ['omarchy-capture-screenshot', 'fullscreen']] : ['dismiss', 'scheduled'])
  })
  test('Screen-record confirmation checks ' + mode + ' after the chooser has opened', () => {
    const control = changingPolicy({ 'screen-record': { toggle: 'allow' } })
    const calls = []
    const page = n => ({ open: () => calls.push(n + ' open'), close: () => calls.push(n + ' close') })
    const c = vm.createContext({
      available: true, enabled: false, parentManaged: true, actionMode: control.actionMode,
      feedbackTimer: { restart: () => calls.push('feedback') }, policyMessage: '',
      wifiPicker: page('wifi'), bluetoothPanelItem: page('bluetooth'), recordPanelItem: page('record'),
      root: { actionMode: control.actionMode, scriptPath: n => n, dismiss: () => calls.push('dismiss'), setOptimistic: (id, value) => calls.push([id, value]) },
      Quickshell: { execDetached: args => calls.push([...args]) }, probeLater: { restart: () => calls.push('probe') }
    })
    const record = quick.slice(quick.indexOf('    id: screenRecord\n'), quick.indexOf('  // Clipboard history'))
    vm.runInContext([method(quick, 'showManagedMessage'), method(quick, 'actionAllowed'), method(quick, 'openPage'), method(record, 'toggle', '    '), method(record, 'start', '    ')].join('\n'), c)
    c.root.actionAllowed = c.actionAllowed
    c.root.openPage = c.openPage
    c.toggle()
    assert.ok(calls.includes('record open'))
    calls.length = 0
    control.update({ 'screen-record': { toggle: mode } })
    c.start('mic')
    if (mode === 'allow') {
      assert.deepEqual(calls, ['record close', ['screen-record', true], 'dismiss', ['sh', 'tile-action.sh', 'screen-record', 'on', 'mic'], 'probe'])
    } else {
      assert.deepEqual(calls, mode === 'block' ? ['feedback'] : [])
      assert.equal(c.policyMessage, mode === 'block' ? 'Managed by your parent' : '')
    }
  })
}
test('Live policy observer closes only restricted Wi-Fi, Bluetooth and recording pickers', () => {
  const routes = [['wifi', 'details'], ['bluetooth', 'details'], ['screen-record', 'toggle']]
  const control = changingPolicy({})
  const closed = []
  const panel = id => ({ close: () => closed.push(id) })
  const c = vm.createContext({ root: { parentUiReady: true, actionMode: control.actionMode },
    wifiPicker: panel('wifi'), bluetoothPanelItem: panel('bluetooth'), recordPanelItem: panel('screen-record') })
  vm.runInContext(method(quick, 'onSnapshotChanged', '    '), c)
  for (const id of routes.map(pair => pair[0])) for (const restricted of ['block', 'hide']) {
    closed.length = 0
    control.update(Object.fromEntries(routes.map(([name, action]) => [name, { [action]: name === id ? restricted : 'allow' }])))
    c.onSnapshotChanged()
    assert.deepEqual(closed, [id])
  }
})
test('Permitted hotspot reports the actual Wi-Fi picker denial when its own radio is available', () => {
  const control = changingPolicy({})
  const calls = []
  const panel = name => ({ open: () => calls.push(name + ' open'), close: () => calls.push(name + ' close') })
  const c = vm.createContext({
    parentManaged: true, actionMode: control.actionMode, feedbackTimer: { restart: () => calls.push('feedback') },
    root: { dismiss: () => calls.push('dismiss') }, wifiPicker: panel('wifi'), bluetoothPanelItem: panel('bt'),
    recordPanelItem: panel('record'), backends: {}, policyMessage: ''
  })
  vm.runInContext(['showManagedMessage', 'actionAllowed', 'openTileDetails', 'openWifiPanel', 'openPage'].map(k => method(quick, k)).join('\n'), c)
  c.root.openWifiPanel = c.openWifiPanel
  const body = quick.slice(quick.indexOf('    id: hotspot\n')).match(/    function openDetails\(\) \{([^\n]+)\}/)
  assert.ok(body)
  c.backends.hotspot = { available: true, openDetails: vm.runInContext('(function(){' + body[1] + '})', c) }
  for (const mode of modes) {
    calls.length = 0
    c.policyMessage = ''
    control.update({ hotspot: { details: 'allow' }, wifi: { details: mode } })
    const response = c.openTileDetails('hotspot')
    assert.equal(calls.includes('wifi open'), mode === 'allow')
    assert.equal(calls.includes('dismiss'), mode === 'allow')
    if (mode !== 'allow') assert.equal(response, 'managed')
    assert.equal(c.policyMessage, mode === 'block' ? 'Managed by your parent' : '')
  }
})
const voice = read('omamobile/shell/plugins/omamobile.voice/Voice.qml')
const clipboard = read('omarchy/shell/plugins/clipboard/Clipboard.qml')
function rootPolicy(parsed) {
  return {
    locked: parsed.locked, networkDetails: policy.actionMode(parsed, 'mobile-data', 'details'), Policy: policy,
    allowsEquivalentTileAction: (id, a) => policy.allowsEquivalentTileAction(parsed, id, a),
    actionMode: (id, a) => policy.actionMode(parsed, id, a)
  }
}
for (const variant of ['legacy', 'unlocked', 'allow', 'block', 'hide', 'invalid']) {
  test('Equivalent native actions preserve unrelated operations under ' + variant, () => {
    const ids = ['clipboard', 'keyboard', 'dictation', 'night-light', 'dnd', 'stay-awake']
    const allowed = ['legacy', 'allow', 'unlocked'].includes(variant)
    const p = variant === 'invalid' ? policy.parse('!') : variant === 'legacy' ? policy.parse('{"version":1,"locked":true}') :
      parse({ tiles: Object.fromEntries(ids.map(id => [id, { toggle: variant === 'unlocked' ? 'hide' : variant }])) }, variant !== 'unlocked')
    for (const id of ids) assert.equal(policy.allowsEquivalentTileAction(p, id, 'toggle'), allowed)
    if (variant === 'legacy') assert.equal(policy.actionMode(p, 'clipboard', 'toggle'), 'hide')
    const c = vm.createContext(rootPolicy(p))
    vm.runInContext(method(control, 'allowsSurface') + '\n' + method(control, 'allowsCall'), c)
    assert.equal(c.allowsSurface('omarchy.clipboard', '{}'), allowed)
    assert.equal(c.allowsSurface('omamobile.voice', '{}'), allowed)
    assert.equal(c.allowsSurface('omamobile.voice', '{"page":"settings"}'), variant === 'unlocked')
    for (const method of ['open', 'toggle']) assert.equal(c.allowsCall('omarchy.clipboard', method), allowed)
    for (const method of ['showKeyboard', 'hideKeyboard', 'toggleKeyboard', 'setVisible']) assert.equal(c.allowsCall('omamobile.keyboard', method), allowed)
    assert.equal(c.allowsCall('omamobile.keyboard', 'state'), true)
    assert.equal(c.allowsCall('omamobile.keyboard', 'languages'), variant === 'unlocked')
    assert.equal(c.allowsCall('omarchy.clipboard', 'close'), true)
    const args = []
    const paste = vm.createContext({ historyAllowed: allowed, root: { opened: false, disarmPointer() {}, rebuildDisplay() { args.push('render') } },
      Qt: { callLater() {} }, keyCatcher: {} })
    vm.runInContext(method(clipboard, 'open'), paste)
    const result = paste.open('{}')
    assert.equal(paste.root.opened, allowed)
    assert.equal(result, allowed ? undefined : 'managed')

  })
}
for (const choice of ['allow', 'block', 'hide']) {
  test('Voice recording start and done commands check actual current ' + choice + ' before acting', () => {
    const allowed = choice === 'allow'
    const p = target('dictation', choice)
    const sent = []
    const c = vm.createContext({
      dictationAllowed: policy.allowsEquivalentTileAction(p, 'dictation', 'toggle'),
      busy: false, phase: 'idle', mine: false, chooserOpen: false, appOnScreen: false, agentInFront: false, transcriptPath: '/qa/dictation',
      safeDestination: value => value, VoiceModel: { contextDestination: () => 'type', startArgv: path => ['begin', path], STOP_ARGV: ['stop'] },
      deliveredTimer: { stop() {} }, editor: {}, startProc: {}, startTimeout: { restart() {} }, stateFile: { reload() {} },
      Quickshell: { execDetached: args => sent.push([...args]) }
    })
    vm.runInContext(['listen', 'start', 'toggle', 'press', 'done'].map(k => method(voice, k)).join('\n'), c)
    for (const entry of ['start', 'toggle', 'press']) {
      c.phase = 'idle'
      c.startProc.running = false
      c.mine = false
      assert.equal(c[entry](), allowed ? 'listening' : 'managed')
      assert.equal(c.startProc.running, allowed)
      assert.equal(c.mine, allowed)
    }
    c.phase = 'listening'
    assert.equal(c.done(), allowed ? 'ok' : 'managed')
    assert.deepEqual(sent, allowed ? [['stop']] : [])
    if (!allowed) {
      vm.runInContext(method(voice, 'applyTranscript'), c)
      assert.equal(c.applyTranscript('text'), 'managed')
    }
  })
}
test('A generic tile permission cannot promise independently forbidden destinations', () => {
  for (const locked of [true, false]) {
    const p = parse({ tiles: { 'dark-theme': { toggle: 'allow', details: 'allow' }, dictation: { toggle: 'allow', details: 'allow' }, fingerprint: { toggle: 'allow' } } }, locked)
    const c = harness(p, true)
    const root = vm.createContext(rootPolicy(p))
    vm.runInContext(method(control, 'allowsSurface'), root)
    c.parentUiPolicy = root
    vm.runInContext(method(quick, 'destinationAllowed'), c)
    for (const [id, a] of [['dark-theme', 'details'], ['dictation', 'details'], ['fingerprint', 'toggle']]) {
      c.calls.length = 0
    c.policyMessage = ''
      const result = a === 'details' ? c.openTileDetails(id) : c.toggleTile(id)
      if (locked) {
        assert.equal(result, 'managed')
        assert.deepEqual(c.calls, ['feedback'])
        assert.equal(c.policyMessage, 'Managed by your parent')
      } else assert.ok(c.calls.includes(id + '.' + a))
    }
  }
})

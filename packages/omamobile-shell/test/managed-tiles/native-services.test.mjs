// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import test from 'node:test'
import vm from 'node:vm'
import { source as read, loadPolicy, method, baseline } from './bundle.mjs'

// Bind the actual service methods to inert process records. The tests can
// inspect commands without starting any host process.
const legacy = baseline === 'Omarchy 4.0.6 / mobile shell 0.2.107'
const resolver = loadPolicy(read('omamobile/managed-ui/Policy.js'))
const adapter = read('omamobile/managed-ui/ManagedUiPolicy.qml')
const plugin = name => read('omarchy/shell/plugins/' + name + '/Service.qml')
const sources = { dnd: plugin('notifications'), 'stay-awake': plugin('services/idle'),
  'night-light': plugin('services/nightlight') }

function setPolicy(context, tile, setting) {
  let raw = { version: 1, locked: true }
  if (setting === 'invalid') raw = '{'
  else if (setting !== 'legacy') raw['omamobile.quicksettings'] = { tiles: { [tile]: { toggle: setting } } }
  context.parentUiPolicy.snapshot = resolver.parse(typeof raw === 'string' ? raw : JSON.stringify(raw))
  assert.equal(context.parentUiPolicy.snapshot.valid, setting !== 'invalid')
}

function makeService(tile, setting) {
  const parentUiPolicy = vm.createContext({ Policy: resolver })
  vm.runInContext(method(adapter, 'allowsEquivalentTileAction'), parentUiPolicy)
  const context = vm.createContext({ parentUiPolicy })
  context.root = context
  context.service = context
  setPolicy(context, tile, setting)
  const source = sources[tile]
  const ipcSource = source.slice(source.search(/^  (?:ShellIpc|IpcHandler) \{/m))
  const serviceMethods = {
    dnd: legacy ? ['setDoNotDisturb', 'dndState'] : ['setDoNotDisturb', 'saveQuiet'],
    'stay-awake': ['applyStayAwake', 'setIdleEnabled', 'persistStayAwake', 'refreshStayAwakeState'],
    'night-light': ['applyTemperature', 'setNightlight', 'toggle', 'runApply', 'refresh']
  }[tile]
  for (const name of serviceMethods) {
    vm.runInContext(method(source, name, name === 'dndState' ? '    ' : '  '), context)
  }
  function ipc(name, ...args) {
    return vm.runInContext('(' + method(ipcSource, name, '    ') + ')', context)(...args)
  }
  function finishProcess(id) {
    const marker = 'id: ' + id + '\n    onExited: '
    const start = source.indexOf(marker)
    assert.notEqual(start, -1, id)
    const callback = source.slice(start + marker.length)
    const end = callback.indexOf('\n    }') + 6
    assert.ok(end > 6, id + ' exit handler')
    vm.runInContext('(' + callback.slice(0, end) + ')()', context)
  }
  return { c: context, ipc, finishProcess }
}

function dnd(setting) {
  const service = makeService('dnd', setting)
  const saved = []
  if (legacy) {
    service.c.persisted = { doNotDisturb: false }
    Object.defineProperty(service.c, 'doNotDisturb', { get() { return service.c.persisted.doNotDisturb } })
  } else {
    Object.assign(service.c, { doNotDisturb: false, saveSoon: key => saved.push(key) })
  }
  return { ...service, saved }
}

function idle(setting) {
  const service = makeService('stay-awake', setting)
  Object.assign(service.c, {
    stayAwake: false, stayAwakeStateLoaded: true,
    stayAwakeStateWriter: { running: false }, stayAwakeStateProbe: { running: false },
    logEvent() {}, cancelIdleCycle() {}, Qt: { callLater() {} }
  })
  Object.defineProperty(service.c, 'idleEnabled', { get() { return !service.c.stayAwake } })
  return service
}

function night(setting) {
  const service = makeService('night-light', setting)
  Object.assign(service.c, {
    temperature: 6500, nightTemperature: 4000, dayTemperature: 6500,
    stateLoaded: true, applyProcess: { running: false }, statusProbe: { running: false }
  })
  Object.defineProperty(service.c, 'enabled', { get() { return service.c.temperature === 4000 } })
  return service
}

for (const setting of ['allow', 'legacy', 'block', 'hide', 'invalid']) {
  const permitted = setting === 'allow' || setting === 'legacy'
  test('DND set, toggle, readback and quiet persistence under ' + setting, () => {
    const { c, ipc, saved } = dnd(setting)
    assert.equal(ipc('setDnd', 'yes'), permitted ? 'on' : 'managed')
    assert.equal(ipc('isDnd'), permitted ? 'on' : 'off')
    assert.equal(ipc('toggleDnd'), permitted ? 'off' : 'managed')
    assert.equal(c.setDoNotDisturb(false), permitted ? 'off' : 'managed')
    assert.equal(c.doNotDisturb, false)
    if (legacy) assert.equal(c.persisted.doNotDisturb, false)
    else assert.deepEqual(saved, permitted ? ['quiet', 'quiet'] : [])
  })
  test('Stay Awake enable, disable, toggle and marker writer under ' + setting, () => {
    const { c, ipc } = idle(setting)
    assert.equal(ipc('disable'), permitted ? 'disabled' : 'managed')
    assert.equal(c.stayAwake, permitted)
    assert.equal(c.stayAwakeStateWriter.running, permitted)
    if (permitted) assert.match(c.stayAwakeStateWriter.command.at(-1), /touch.*stay-awake/)
    assert.equal(ipc('toggle'), permitted ? 'enabled' : 'managed')
    assert.equal(ipc('enable'), permitted ? 'enabled' : 'managed')
    assert.equal(c.stayAwake, false)
    if (!permitted) assert.equal(c.stayAwakeStateWriter.command, undefined)
  })
  test('Night Light enable, disable, toggle, status and apply command under ' + setting, () => {
    const { c, ipc } = night(setting)
    assert.equal(ipc('enable'), permitted ? 'enabled' : 'managed')
    assert.equal(c.applyProcess.running, permitted)
    if (permitted) assert.match(c.applyProcess.command.at(-1), /temperature 4000/)
    assert.equal(JSON.parse(ipc('status')).enabled, permitted)
    assert.equal(ipc('disable'), permitted ? 'disabled' : 'managed')
    assert.equal(ipc('toggle'), permitted ? 'enabled' : 'managed')
    assert.equal(c.temperature, permitted ? 4000 : 6500)
    if (!permitted) assert.equal(c.applyProcess.command, undefined)
  })
}

test('Stay Awake observes a changed marker under block without persisting it', () => {
  const { c } = idle('block')
  assert.equal(c.applyStayAwake(true, false, 'state-file'), 'disabled')
  assert.equal(c.stayAwake, true)
  assert.equal(c.stayAwakeStateWriter.running, false)
})

for (const setting of ['allow', 'block']) {
  test('Stay Awake rechecks queued marker write under ' + setting, () => {
    const { c, ipc, finishProcess } = idle('allow')
    assert.equal(ipc('disable'), 'disabled')
    assert.equal(ipc('enable'), 'enabled')
    assert.equal(c.hasPendingStayAwakePersist, true)
    setPolicy(c, 'stay-awake', setting)
    c.stayAwakeStateWriter.running = false
    finishProcess('stayAwakeStateWriter')
    assert.equal(c.hasPendingStayAwakePersist, false)
    assert.equal(c.stayAwakeStateWriter.running, setting === 'allow')
    assert.equal(c.stayAwakeStateProbe.running, setting !== 'allow')
    if (setting === 'allow') assert.match(c.stayAwakeStateWriter.command.at(-1), /rm -f.*stay-awake/)
  })
  test('Night Light rechecks queued temperature under ' + setting, () => {
    const { c, ipc, finishProcess } = night('allow')
    assert.equal(ipc('enable'), 'enabled')
    assert.equal(ipc('disable'), 'disabled')
    assert.equal(c.hasPendingTemperature, true)
    setPolicy(c, 'night-light', setting)
    c.applyProcess.running = false
    finishProcess('applyProcess')
    assert.equal(c.hasPendingTemperature, false)
    assert.equal(c.applyProcess.running, setting === 'allow')
    assert.equal(c.statusProbe.running, setting !== 'allow')
    if (setting === 'allow') {
      const daylight = c.applyProcess.command.at(-1)
      assert.match(daylight, /temperature 6500/)
      if (!legacy) assert.match(daylight, /identity/)
    }
  })
}

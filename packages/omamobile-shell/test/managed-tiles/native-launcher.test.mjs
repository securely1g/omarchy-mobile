// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import test from 'node:test'
import vm from 'node:vm'
import { loadPolicy, method, source } from './bundle.mjs'

const policySource = source('omamobile/managed-ui/ManagedUiPolicy.qml')
const policyJs = loadPolicy(source('omamobile/managed-ui/Policy.js'))
const home = source('omamobile/shell/plugins/omamobile.home/Home.qml')
const drawer = source('omamobile/shell/plugins/omamobile.launcher/Launcher.qml')
const library = source('omarchy/shell/services/AppLibrary.qml')
const adminId = 'org.homenet.ParentalControl'
const adminEntry = { id: adminId, name: 'Parental Control' }

function bind(qml, names, context) {
  const scope = vm.createContext(context)
  for (const name of names) vm.runInContext(method(qml, name), scope)
  return scope
}
function policies(parent, child, installed = true) {
  const snapshot = policyJs.parse(JSON.stringify(parent))
  return bind(policySource, ['isAdminId', 'applicationFile', 'allowsApplication'], {
    snapshot, locked: snapshot.locked, valid: snapshot.valid, launcherAllowed: child,
    applicationAllowlistActive: snapshot.locked && (!snapshot.valid || Array.isArray(snapshot.allowedDesktopIds)),
    filterApplications: child !== null || (snapshot.locked && (!snapshot.valid || Array.isArray(snapshot.allowedDesktopIds))),
    Policy: policyJs, LauncherPolicy: { adminId: adminId + '.desktop' }, adminEntry: installed ? adminEntry : null
  })
}
test('both allowlists gate the displayed page and every native launch action', () => {
  const parentUiPolicy = policies({ version: 1, locked: true, allowedDesktopIds: ['camera.desktop', 'music.desktop'] },
    ['music.desktop', 'game.desktop'])
  const dispatch = []
  const appLibrary = bind(library, ['launch', 'sortedEntries', 'isHiddenEntry'], {
    parentUiPolicy, Quickshell: { execDetached: argv => dispatch.push(Array.from(argv)) },
    DesktopEntries: { applications: { values: ['game', 'camera', 'music', adminId].map(id => ({ id, name: 'override' })) } },
    AppSearch: { sortedEntries: (entries, q, hidden) => entries.filter(e => !hidden(e)).map(entry => ({ entry })) },
    configuredHiddenEntryIds: { [adminId]: true }, desktopHiddenEntryIds: {}, beginLaunchFeedback() {},
    entryName: entry => entry.name
  })
  appLibrary.root = appLibrary
  const appDrawer = bind(drawer, ['launchApp', 'refreshApps'], {
    parentUiPolicy, appLibrary, apps: [], query: '', dismiss() {}, parentManaged: true
  })
  appDrawer.refreshApps()
  assert.deepEqual(Array.from(appDrawer.apps, app => app.id), ['music', adminId])
  assert.equal(appDrawer.apps[1].name, 'Parental Control')
  const homePage = bind(home, ['launch', 'entryFor'], {
    parentUiPolicy, appLibrary, appsRevision: 0, DesktopEntries: { byId: id => ({ id, name: 'override' }) }
  })
  assert.equal(homePage.entryFor(adminId), adminEntry)
  for (const id of ['camera', 'game']) {
    appDrawer.launchApp({ id })
    assert.equal(homePage.launch(id), false)
    appLibrary.launch(id, id)
  }
  assert.equal(dispatch.length, 0)
  assert.equal(homePage.launch('music'), true)
  appDrawer.launchApp({ id: adminId })
  assert.deepEqual(dispatch.map(argv => argv.slice(-2)),
    [['--launch-approved', 'music.desktop'], ['--launch-approved', adminId + '.desktop']])
  const pageFilter = home.slice(home.indexOf('    readonly property var items: {'))
  assert.match(pageFilter, /parentUiPolicy\.filterApplications[\s\S]*?parentUiPolicy\.allowsApplication\(item\.app\)/)
})
test('child control is independent of managed UI lock and recovers through malformed policy', () => {
  const unlocked = { version: 1, locked: false }
  assert.equal(policies(unlocked, null).allowsApplication('camera'), true)
  assert.equal(policies(unlocked, []).allowsApplication('camera'), false)
  assert.equal(policies(unlocked, ['camera.desktop']).allowsApplication('camera'), true)
  assert.equal(policies({ version: 1, locked: true }, ['foot.desktop']).allowsApplication('foot'), false)
  const invalidParent = policies({}, [])
  assert.equal(invalidParent.allowsApplication('camera'), false)
  assert.equal(invalidParent.applicationFile(adminId), '/usr/share/applications/' + adminId + '.desktop')
  assert.equal(policies(unlocked, null, false).allowsApplication(adminId), false)
})

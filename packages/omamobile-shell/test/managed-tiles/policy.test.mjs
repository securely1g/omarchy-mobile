// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import vm from 'node:vm'
import tilesModel from '../../plugins/omamobile.quicksettings/TilesModel.js'

const file = new URL('../../managed-ui/ui-policy/Policy.js', import.meta.url)
const policy = vm.createContext({})
vm.runInContext(readFileSync(file, 'utf8').replace(/^\.pragma library$/m, ''), policy)
const ids = tilesModel.CATALOG.map(tile => tile.id)
const details = ['wifi', 'bluetooth', 'mobile-data', 'hotspot', 'dark-theme', 'dictation']
const modes = ['allow', 'block', 'hide']
const actions = ['toggle', 'details']

function parse(section, locked = true) {
  return policy.parse(JSON.stringify({ version: 1, locked, 'omamobile.quicksettings': section }))
}

test('policy supports every native tile and exactly the six secondary actions', () => {
  assert.deepEqual([...policy.tileIds], ids)
  assert.deepEqual([...policy.detailTiles].sort(), [...details].sort())
})

for (const tile of ids) {
  test(tile + ' can change each action without changing any other action', () => {
    const baseline = parse({})
    for (const action of details.includes(tile) ? actions : ['toggle']) {
      for (const mode of modes) {
        const snapshot = parse({ tiles: { [tile]: { [action]: mode } } })
        assert.equal(snapshot.valid, true)
        for (const other of ids) {
          for (const key of actions) {
            const expected = other === tile && key === action ? mode : policy.actionMode(baseline, other, key)
            assert.equal(policy.actionMode(snapshot, other, key), expected, [tile, action, mode, other, key].join(' '))
          }
        }
      }
    }
  })
}

test('omitted fields retain the original managed and ordinary defaults', () => {
  for (const locked of [true, false]) {
    const snapshot = parse(undefined, locked)
    assert.equal(snapshot.valid, true)
    for (const id of ids) {
      assert.equal(policy.actionMode(snapshot, id, 'toggle'),
        !locked || ['wifi', 'bluetooth', 'mobile-data'].includes(id) ? 'allow' : 'hide')
      assert.equal(policy.actionMode(snapshot, id, 'details'),
        details.includes(id) && (!locked || id === 'wifi' || id === 'bluetooth') ? 'allow' : 'hide')
    }
  }
})

test('the original mobileData spelling remains valid alongside unrelated tile overrides', () => {
  for (const toggle of modes) {
    for (const mode of modes) {
      const snapshot = parse({ mobileData: { toggle, details: mode }, tiles: { dnd: { toggle: 'block' } } })
      assert.equal(snapshot.valid, true)
      assert.equal(policy.actionMode(snapshot, 'mobileData', 'toggle'), toggle)
      assert.equal(policy.actionMode(snapshot, 'mobile-data', 'details'), mode)
    }
  }
})

test('malformed fields and ambiguous mobile-data declarations fail closed', () => {
  const bad = [
    null, [], true, { bad: true }, { mobileData: null }, { tiles: [] },
    { mobileData: { toggle: 'allow' }, tiles: { 'mobile-data': { details: 'block' } } },
    { tiles: { dnd: { details: 'allow' } } }, { tiles: { torch: { toggle: 'wrong' } } },
    { tiles: { constructor: { toggle: 'allow' } } }, { tiles: { screenshot: null } },
    { tiles: { wifi: { details: true } } }, { tiles: { unknown: { toggle: 'allow' } } }
  ]
  for (const section of bad) {
    const snapshot = parse(section)
    assert.equal(snapshot.valid, false, JSON.stringify(section))
    for (const id of ids) assert.equal(policy.actionMode(snapshot, id, 'toggle'), 'hide')
  }
})

test('daily app limits coexist with managed UI on a centrally managed phone', () => {
  const document = {version: 1, locked: false, appTimeLimits: {version: 1, timezone: 'UTC', accounts: {}}}
  assert.equal(policy.parse(JSON.stringify(document)).valid, true)
  assert.equal(policy.parse(JSON.stringify({...document, appTimeLimitsSource: 'configMap'})).valid, true)
  assert.equal(policy.parse(JSON.stringify({...document, appTimeLimits: []})).valid, false)
  assert.equal(policy.parse(JSON.stringify({...document, appTimeLimitsSource: 'unknown'})).valid, false)
})

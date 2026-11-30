// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'

// The native suites execute methods from the builder's output. No QML or
// service implementation is duplicated in a test fixture.
const path = process.env.OMAMOBILE_MANAGED_UI_BUNDLE
assert.ok(path, 'Set OMAMOBILE_MANAGED_UI_BUNDLE to the JSON produced by managed-ui.py build')
const bundle = JSON.parse(readFileSync(path, 'utf8'))
export const baseline = bundle.baseline

export function source(path) {
  const entry = bundle.files.find(file => file.path === 'usr/share/' + path)
  assert.ok(entry, 'Missing bundled file: ' + path)
  const data = Buffer.from(entry.data, 'base64')
  assert.equal(createHash('sha256').update(data).digest('hex'), entry.after_sha256, path)
  return data.toString('utf8')
}

export function loadPolicy(text) {
  const context = vm.createContext({})
  vm.runInContext(text.replace(/^\.pragma library$/m, ''), context)
  return context
}

// QML allows type annotations on IPC methods. Extract the method at its
// declaration indentation so equally named functions in nested objects stay
// separate, then remove the QML types for Node's JavaScript runtime.
export function method(source, name, indent = '  ') {
  const start = source.indexOf('\n' + indent + 'function ' + name + '(')
  assert.notEqual(start, -1, 'Missing QML method ' + name)
  const body = source.slice(start + 1)
  const head = body.slice(0, body.indexOf('\n'))
  if (head.endsWith('}')) return head.replace(/:\s*(string|void)\b/g, '')
  const end = body.indexOf('\n' + indent + '}')
  assert.ok(end >= head.length, 'Missing end of QML method ' + name)
  return body.slice(0, end + indent.length + 2).replace(/:\s*(string|void)\b/g, '')
}

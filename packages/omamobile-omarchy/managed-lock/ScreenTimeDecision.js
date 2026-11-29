// SPDX-License-Identifier: MIT
// The Python helper owns schedule arithmetic. This adapter validates its short
// authorization lease; a delayed response is never permission to unlock.
function timestamp(value) {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z$/.test(value)) return NaN
  return Date.parse(value.replace(/(\.\d{3})\d+Z$/, "$1Z"))
}

function enrolledDevice(text) {
  if (typeof text !== "string" || text.length > 4096) return ""
  var value
  try { value = JSON.parse(text) } catch (error) { return "" }
  return value && value.version === 1 && typeof value.device === "string"
      && /^[a-z][a-z0-9-]{0,62}$/.test(value.device) ? value.device : ""
}

function parse(text, exitCode, startedAt, now, expectedDevice, allowExpired) {
  if (exitCode !== 0 || typeof text !== "string" || text.length > 16384) return null
  var value
  try { value = JSON.parse(text) } catch (error) { return null }
  if (!value || typeof value !== "object" || Array.isArray(value)
      || value.configured !== true || typeof value.blocked !== "boolean"
      || !expectedDevice || value.device !== expectedDevice || typeof value.revision !== "number"
      || !isFinite(value.revision) || value.revision <= 0 || Math.floor(value.revision) !== value.revision
      || typeof value.policySha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.policySha256)
      || typeof value.reason !== "string"
      || ["disabled", "outside_blocked_window", "parent_override", "blocked_window"].indexOf(value.reason) < 0) return null
  var evaluated = timestamp(value.evaluatedAt)
  var until = timestamp(value.validUntil)
  var refresh = timestamp(value.refreshAfter)
  if (!isFinite(evaluated) || !isFinite(until) || !isFinite(refresh) || !isFinite(now) || !isFinite(startedAt)
      || evaluated < startedAt || evaluated > now || until <= evaluated || until - evaluated > 1000
      || refresh < until || refresh - evaluated > 60000
      || (!allowExpired && now >= until) || now < startedAt) return null
  value.evaluatedMs = evaluated
  value.validUntilMs = until
  value.refreshAfterMs = refresh
  return value
}

function fresh(configured, blocked, evaluatedAt, validUntil, now) {
  return configured && !blocked && now >= evaluatedAt && now < validUntil
}

// SPDX-License-Identifier: MIT
.pragma library

// The installer anchors this file and its caller under root-owned /usr/share.
// An unreadable/malformed managed document never returns an unlocked state.
// Keys mirror the November Quick Settings catalog. Only six native backends
// implement a details route; for hotspot and dark theme it is a long press.
var tileIds = ["wifi", "bluetooth", "mobile-data", "airplane", "hotspot", "dnd", "torch",
  "rotation-lock", "location", "nfc", "battery-saver", "dark-theme", "night-light",
  "stay-awake", "mic", "screenshot", "screen-record", "fingerprint", "keyboard", "clipboard", "dictation"]
var detailTiles = ["wifi", "bluetooth", "mobile-data", "hotspot", "dark-theme", "dictation"]

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function has(record, field) {
  return Object.prototype.hasOwnProperty.call(record, field)
}

function validActions(id, actions) {
  if (tileIds.indexOf(id) < 0 || !isRecord(actions)) return false
  return Object.keys(actions).every(function(key) {
    return (key === "toggle" || (key === "details" && detailTiles.indexOf(id) >= 0))
      && ["allow", "block", "hide"].indexOf(actions[key]) >= 0
  })
}

function parseTiles(section) {
  if (!isRecord(section) || !Object.keys(section).every(function(k) { return k === "mobileData" || k === "tiles" }))
    return null
  var tiles = has(section, "tiles") ? section.tiles : {}
  if (!isRecord(tiles) || !Object.keys(tiles).every(function(id) { return validActions(id, tiles[id]) }))
    return null
  if (has(section, "mobileData")) {
    if (has(tiles, "mobile-data") || !validActions("mobile-data", section.mobileData)) return null
    tiles["mobile-data"] = section.mobileData
  }
  return tiles
}

function parse(text) {
  try {
    var document = String(text)
    if (document.length > 65536)
      return { valid: false, locked: true, reason: "Parent UI policy is too large" }
    var value = JSON.parse(document)
    if (!value || typeof value !== "object" || Array.isArray(value)
        || value.version !== 1
        || typeof value.locked !== "boolean"
        || !Object.prototype.hasOwnProperty.call(value, "locked"))
      return { valid: false, locked: true, reason: "Invalid parent UI policy" }
    var allowedFields = ["version", "locked", "allowedDesktopIds", "omamobile.quicksettings", "screenTime", "appTimeLimits", "appTimeLimitsSource"]
    if (Object.keys(value).some(function(k) { return allowedFields.indexOf(k) < 0 }))
      return { valid: false, locked: true, reason: "Unknown parent UI policy field" }
    // The enrolled Screen Time helper validates and enforces this section.
    if (has(value, "screenTime") && !isRecord(value.screenTime))
      return { valid: false, locked: true, reason: "Invalid Screen Time section" }
    // The app-time helper owns validation of the quota section's contents.
    if (has(value, "appTimeLimits") && !isRecord(value.appTimeLimits))
      return { valid: false, locked: true, reason: "Invalid application time limits" }
    if (has(value, "appTimeLimitsSource") && (value.appTimeLimitsSource !== "configMap" || !has(value, "appTimeLimits")))
      return { valid: false, locked: true, reason: "Invalid application limit source" }
    var result = { valid: true, locked: value.locked, reason: "" }
    if (Object.prototype.hasOwnProperty.call(value, "allowedDesktopIds")) {
      if (!validDesktopIds(value.allowedDesktopIds))
        return { valid: false, locked: true, reason: "Invalid managed desktop allowlist" }
      result.allowedDesktopIds = value.allowedDesktopIds
    }
    if (Object.prototype.hasOwnProperty.call(value, "omamobile.quicksettings")) {
      result.tiles = parseTiles(value["omamobile.quicksettings"])
      if (!result.tiles) return { valid: false, locked: true, reason: "Invalid Quick Settings tile policy" }
    }
    return result
  } catch (error) {
    return { valid: false, locked: true, reason: "Parent UI policy could not be loaded" }
  }
}

// Resolve the same decision for rendering, pointer gestures and Shell actions.
function actionMode(snapshot, tileId, action) {
  var id = tileId === "mobileData" ? "mobile-data" : tileId
  if (!snapshot || !snapshot.valid || tileIds.indexOf(id) < 0) return "hide"
  if (action !== "toggle" && (action !== "details" || detailTiles.indexOf(id) < 0)) return "hide"
  if (!snapshot.locked) return "allow"
  if (snapshot.tiles && has(snapshot.tiles, id) && has(snapshot.tiles[id], action))
    return snapshot.tiles[id][action]
  if (id === "wifi" || id === "bluetooth" || (id === "mobile-data" && action === "toggle"))
    return "allow"
  return "hide"
}

// Native Shell actions predate the managed tile list. An omitted tile policy
// leaves their normal behavior intact; an explicit restriction covers both routes.
function allowsEquivalentTileAction(snapshot, id, action) {
  if (!snapshot || !snapshot.valid) return false
  if (!snapshot.locked || !snapshot.tiles || !has(snapshot.tiles, id) || !has(snapshot.tiles[id], action))
    return true
  return actionMode(snapshot, id, action) === "allow"
}

function validDesktopIds(ids) {
  if (!Array.isArray(ids) || ids.length < 1 || ids.length > 32) return false
  return ids.every(function(id, index) {
    return typeof id === "string" && id.length <= 128
      && /^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.desktop$/.test(id)
      && ids.indexOf(id) === index
  })
}

function systemDesktopFile(id, ids) {
  if (!Array.isArray(ids)) return ""
  var key = String(id || "")
  if (ids.indexOf(key) >= 0) return "/usr/share/applications/" + key
  return ids.indexOf(key + ".desktop") >= 0 ? "/usr/share/applications/" + key + ".desktop" : ""
}

function normalizedApplicationId(id) {
  return String(id || "").toLowerCase().replace(/\.desktop$/, "")
}

function allowsApplication(id) {
  var key = normalizedApplicationId(id)
  if (!key) return false
  var blocked = ["foot", "footclient", "foot-server", "alacritty", "kitty", "konsole",
    "org.gnome.console", "org.gnome.terminal", "org.gnome.nautilus", "org.gnome.settings",
    "thunar", "pcmanfm", "nvim", "neovim", "vim", "emacs", "omarchy-terminal",
    "omarchy-settings", "omarchy-menu", "omarchy-agent", "omarchy-ai", "omarchy-dev-gallery",
    "system-config-printer", "systemsettings", "kcm_kaccounts", "disk usage", "docker"]
  return blocked.indexOf(key) === -1
    && !/(^|[._-])(settings|terminal|agent)([._-]|$)/.test(key)
}

function allowsPlugin(id, manifest) {
  if (!manifest) return false
  var key = String(id || "")
  var core = ["omarchy.background", "omarchy.bar", "omarchy.clipboard", "omarchy.emojis",
    "omarchy.lock", "omarchy.notifications", "omarchy.osd", "omarchy.polkit",
    "omarchy.reminders", "omarchy.battery", "omarchy.idle", "omarchy.media", "omarchy.nightlight"]
  if (core.indexOf(key) !== -1) return manifest.__isFirstParty === true
  var mobile = ["omamobile.access", "omamobile.back", "omamobile.bar", "omamobile.call",
    "omamobile.fingerprint", "omamobile.home", "omamobile.keyboard", "omamobile.launcher",
    "omamobile.quicksettings", "omamobile.switcher", "omamobile.voice"]
  return mobile.indexOf(key) !== -1
    && String(manifest.__sourceDir || "").replace(/\/$/, "")
      === "/usr/share/omamobile/shell/plugins/" + key
}

function allowsSurface(id, payload) {
  var key = String(id || "")
  // Fingerprint authentication is a keep-loaded sensor/lock service. Summoning
  // its panel always opens enrollment, so only its passive service remains.
  if (["omarchy.menu", "omarchy.settings", "omarchy.agents", "omarchy.image-picker",
      "omarchy.dev-gallery", "omamobile.mobilenetwork", "omamobile.update",
      "omamobile.fingerprint"].indexOf(key) !== -1) return false
  var value = {}
  try { value = payload ? JSON.parse(String(payload)) : {} } catch (error) { return false }
  if (!value || typeof value !== "object" || Array.isArray(value)) return false
  if (key === "omamobile.home" && value.edit === true) return false
  if (key === "omamobile.quicksettings"
      && value.page !== undefined && ["", "wifi", "bluetooth"].indexOf(String(value.page)) === -1)
    return false
  if (key === "omamobile.voice"
      && ["settings", "agent", "agents"].indexOf(String(value.page || "")) !== -1) return false
  return true
}

function allowsCall(id, method) {
  var key = String(id || "")
  var call = String(method || "")
  if (key === "omamobile.fingerprint") return call === "state"
  if (key === "omamobile.keyboard"
      && ["languages", "pickLanguage", "removeLanguage", "change", "refreshLanguages"].indexOf(call) !== -1)
    return false
  if (key === "omamobile.call" && call === "run") return false
  return ["omarchy.menu", "omarchy.settings", "omarchy.agents", "omarchy.image-picker",
    "omarchy.dev-gallery", "omamobile.mobilenetwork", "omamobile.update"].indexOf(key) === -1
}

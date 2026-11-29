// SPDX-License-Identifier: MIT
.pragma library

// The installer anchors this file and its caller under root-owned /usr/share.
// An unreadable/malformed managed document never returns an unlocked state.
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
    if (Object.prototype.hasOwnProperty.call(value, "allowedDesktopIds")) {
      if (Object.keys(value).length !== 3 || !validDesktopIds(value.allowedDesktopIds))
        return { valid: false, locked: true, reason: "Invalid managed desktop allowlist" }
      return { valid: true, locked: value.locked, reason: "", allowedDesktopIds: value.allowedDesktopIds }
    }
    if (Object.keys(value).length !== 2)
      return { valid: false, locked: true, reason: "Invalid parent UI policy" }
    return { valid: true, locked: value.locked, reason: "" }
  } catch (error) {
    return { valid: false, locked: true, reason: "Parent UI policy could not be loaded" }
  }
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
  if (!key.endsWith(".desktop")) key += ".desktop"
  return ids.indexOf(key) === -1 ? "" : "/usr/share/applications/" + key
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

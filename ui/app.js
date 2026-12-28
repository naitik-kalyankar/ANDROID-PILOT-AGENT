const DEFAULT_RELAY = "https://twinbros.ripplecut.in"  // the owner's live dashboard; users only need a pairing code
const { invoke } = window.__TAURI__.core
const $ = (id) => document.getElementById(id)
const text = (id, v) => { $(id).textContent = v }
const LABEL = { connected: "Connected", connecting: "Connecting…", error: "Not connected", not_configured: "Not set up" }

const tabs = [...document.querySelectorAll("[role=tab]")]
function show(tab) {
  tabs.forEach((t) => {
    const on = t === tab
    t.setAttribute("aria-selected", String(on))
    $(t.getAttribute("aria-controls")).hidden = !on
  })
  if (tab.id === "t-logs") loadLogs()
  if (tab.id === "t-status") { loadTools(); loadPhones() }
}
tabs.forEach((t) => t.addEventListener("click", () => show(t)))
tabs.forEach((t, i) => t.addEventListener("keydown", (e) => {
  if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
    const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length]
    next.focus(); show(next)
  }
}))

const ago = (ts) => {
  if (!ts) return "never"
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts))
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)} min ago` : new Date(ts * 1000).toLocaleString()
}

let formFilled = false
async function loadStatus() {
  const s = await invoke("get_status")
  const b = s.bridge
  $("badge").dataset.s = b.state; text("badge", LABEL[b.state] ?? b.state)
  $("dot").dataset.s = b.state
  text("bridge-title", `Bridge: ${LABEL[b.state] ?? b.state}`)
  text("bridge-detail", b.detail || (b.state === "connected" ? "The relay can reach this laptop and its phones." : ""))
  text("f-relay", s.relay_url || "–"); text("f-name", s.name || "–"); text("f-last", ago(b.last_ok))
  text("root", s.clips_root); $("send-mac").disabled = !s.paired
  text("a-version", s.version); text("a-os", s.os === "macos" ? "macOS" : s.os === "windows" ? "Windows" : s.os)
  if (!formFilled) { $("relay").value = s.relay_url || DEFAULT_RELAY; $("name").value = s.name; formFilled = true }
  $("paired-note").hidden = !s.paired
  $("remote-ok").checked = s.remote_allowed
  $("remote-post").checked = s.remote_posting
  text("paired-note", s.paired ? `Paired as device ${s.device_id}. Pair again only to replace this identity.` : "")
}

async function loadPhones() {
  const ul = $("phones"); ul.replaceChildren()
  try {
    const phones = await invoke("list_phones")
    $("phones-empty").hidden = phones.length > 0
    for (const p of phones) {
      const li = document.createElement("li")
      const a = document.createElement("span"); a.textContent = `${p.model} · ${p.serial}`
      const b = document.createElement("span"); b.textContent = p.state === "device" ? "Ready" : p.state; b.className = "muted"
      li.append(a, b); ul.append(li)
      if (p.state === "device") addKeyboardRow(ul, p)
    }
  } catch (e) { $("phones-empty").hidden = false; text("phones-empty", String(e)) }
}
$("refresh-phones").addEventListener("click", loadPhones)

async function loadTools() {
  const t = await invoke("adb_status")
  text("tools-status", t.found ? `Installed · version ${t.version || "unknown"}${t.bundled ? " (kept by this app)" : " (found on this computer)"}` : "Not installed. Phones can’t be reached until it is.")
  const b = $("install-tools"); b.hidden = false; b.textContent = t.found ? (t.bundled ? "Update" : "Install own copy") : "Install"
}
$("install-tools").addEventListener("click", async () => {
  const b = $("install-tools"); b.disabled = true; text("tools-msg", "Downloading and checking Google’s platform-tools… this can take a minute.")
  try { await invoke("install_platform_tools"); text("tools-msg", "Installed.") } catch (e) { text("tools-msg", String(e)) }
  b.disabled = false; await loadTools(); await loadPhones()
})

async function loadLogs() {
  const lines = await invoke("get_logs")
  const ol = $("log")
  ol.replaceChildren(...lines.map((l) => {
    const li = document.createElement("li")
    const t = document.createElement("time"); t.textContent = new Date(l.ts * 1000).toLocaleTimeString()
    const m = document.createElement("span"); m.textContent = l.msg; m.className = l.level
    li.append(t, m); return li
  }))
  if ($("follow").checked) ol.scrollTop = ol.scrollHeight
}
$("clear-logs").addEventListener("click", async () => { await invoke("clear_logs"); loadLogs() })
$("copy-logs").addEventListener("click", async () => {
  const lines = await invoke("get_logs")
  try { await navigator.clipboard.writeText(lines.map((l) => `${new Date(l.ts * 1000).toISOString()} ${l.msg}`).join("\n")) } catch {}
})

function msg(id, kind, t) { const el = $(id); el.className = `msg ${kind}`; el.textContent = t }

$("settings").addEventListener("submit", async (e) => {
  e.preventDefault()
  $("pair").disabled = true; msg("settings-msg", "", "Pairing…")
  try {
    await invoke("pair_device", { relayUrl: $("relay").value, name: $("name").value, code: $("code").value })
    $("code").value = ""
    msg("settings-msg", "ok", "Paired. Connecting…")
    formFilled = false; loadStatus()
  } catch (err) { msg("settings-msg", "bad", String(err)) }
  $("pair").disabled = false
})
$("forget").addEventListener("click", async () => {
  if (!confirm("Forget this connection? The key is removed from this laptop. Also remove the laptop on the dashboard.")) return
  await invoke("forget_connection")
  $("relay").value = ""; $("name").value = ""; $("code").value = ""
  msg("settings-msg", "ok", "Connection forgotten."); loadStatus()
})

$("check").addEventListener("click", async () => {
  $("check").disabled = true; msg("update-msg", "", "Checking…"); $("install").hidden = true; $("notes").hidden = true
  try {
    const u = await invoke("check_update")
    if (u.available) {
      msg("update-msg", "ok", `Version ${u.version} is available.`)
      $("install").hidden = false; $("install").className = "primary"
      if (u.notes) { $("notes").textContent = u.notes; $("notes").hidden = false }
    } else msg("update-msg", "ok", "You have the latest version.")
  } catch (err) { msg("update-msg", "bad", String(err)) }
  $("check").disabled = false
})
$("install").addEventListener("click", async () => {
  $("install").disabled = true; msg("update-msg", "", "Downloading… the app restarts when it is done.")
  try { await invoke("install_update") } catch (err) { msg("update-msg", "bad", String(err)); $("install").disabled = false }
})

$("pick-root").addEventListener("click", async () => {
  try { await invoke("pick_clips_folder"); msg("xfer-msg", "ok", "Clips folder changed."); loadStatus() } catch (e) { if (String(e) !== "cancelled") msg("xfer-msg", "bad", String(e)) }
})
$("send-mac").addEventListener("click", async () => {
  $("send-mac").disabled = true; msg("xfer-msg", "", "Sending…")
  try { msg("xfer-msg", "ok", await invoke("send_to_mac")) } catch (e) { msg("xfer-msg", String(e) === "cancelled" ? "" : "bad", String(e) === "cancelled" ? "" : String(e)) }
  $("send-mac").disabled = false
})

loadStatus(); loadTools(); loadPhones()
setInterval(() => { if (document.visibilityState === "visible") { loadStatus(); if (!$("p-logs").hidden) loadLogs() } }, 3000)

$("remote-ok").addEventListener("change", async (e) => {
  try { await invoke("set_remote", { allowed: e.target.checked }) } catch (err) { text("settings-msg", String(err)); e.target.checked = !e.target.checked }
})

async function addKeyboardRow(ul, p) {
  const li = document.createElement("li"); li.className = "muted"
  const label = document.createElement("span"); label.textContent = "ADB Keyboard (for emoji and non-English captions): checking…"
  li.append(label); ul.append(li)
  try {
    if (await invoke("adb_keyboard_installed", { serial: p.serial })) { label.textContent = "ADB Keyboard: installed"; return }
  } catch (e) { label.textContent = "ADB Keyboard: " + String(e); return }
  label.textContent = "ADB Keyboard: not installed"
  const btn = document.createElement("button"); btn.textContent = "Install ADB Keyboard"
  const msg = document.createElement("span"); msg.className = "msg"; msg.setAttribute("role", "status")
  btn.addEventListener("click", async () => {
    btn.disabled = true; msg.textContent = "Installing… look at the phone, it may ask you to allow it."
    try { msg.textContent = await invoke("install_adb_keyboard", { serial: p.serial }); label.textContent = "ADB Keyboard: installed"; btn.remove() } catch (e) { msg.textContent = String(e); btn.disabled = false }
  })
  li.append(" ", btn, " ", msg)
}

$("remote-post").addEventListener("change", async (e) => {
  try { await invoke("set_remote_posting", { allowed: e.target.checked }) } catch (err) { text("settings-msg", String(err)); e.target.checked = !e.target.checked }
})

// Android Pilot Agent: runs on a laptop that has phones plugged in and keeps one OUTBOUND connection to the main dashboard's relay.
// Nothing here listens for connections. The laptop's private key lives in the system keychain, never in a file, and the window can only
// call the commands registered below. Identity: this laptop makes its own Ed25519 key pair, pairs once with a one-time code from the
// owner's dashboard (only the PUBLIC key is sent), then signs every request, so a captured request can't be replayed or altered.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_updater::UpdaterExt;

const KEYRING_SERVICE: &str = "com.androidpilot.agent";
const KEYRING_USER: &str = "device-key";
const MAX_LOG_LINES: usize = 500;
const MAX_LOG_FILE: u64 = 1_000_000;

#[derive(Clone, Serialize, Default)]
struct Bridge {
    state: String, // not_configured | connecting | connected | error
    detail: String,
    last_ok: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Settings {
    relay_url: String,
    name: String,
    #[serde(default)]
    device_id: String,
}

#[derive(Clone, Serialize)]
struct Line {
    ts: u64,
    level: String,
    msg: String,
}

struct Shared {
    bridge: Mutex<Bridge>,
    logs: Mutex<VecDeque<Line>>,
    log_file: Mutex<Option<PathBuf>>,
    wake: tokio::sync::Notify,
}

type Sh<'a> = State<'a, Arc<Shared>>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn log(sh: &Shared, level: &str, msg: &str) {
    let line = Line { ts: now(), level: level.into(), msg: msg.chars().take(400).collect() };
    if let Some(path) = sh.log_file.lock().unwrap().clone() {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{}\t{}\t{}", line.ts, line.level, line.msg);
        }
    }
    let mut logs = sh.logs.lock().unwrap();
    if logs.len() >= MAX_LOG_LINES {
        logs.pop_front();
    }
    logs.push_back(line);
}

fn set_bridge(sh: &Shared, state: &str, detail: &str, ok: bool) {
    let changed = {
        let mut b = sh.bridge.lock().unwrap();
        let changed = b.state != state || b.detail != detail;
        b.state = state.into();
        b.detail = detail.into();
        if ok {
            b.last_ok = Some(now());
        }
        changed
    };
    if changed {
        log(sh, if state == "error" { "warn" } else { "info" }, &format!("Bridge: {state}{}", if detail.is_empty() { String::new() } else { format!(" ({detail})") }));
    }
}

fn settings_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("settings.json"))
}

fn load_settings(app: &AppHandle) -> Settings {
    settings_path(app).and_then(|p| std::fs::read_to_string(p).ok()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn key_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| e.to_string())
}

fn load_key() -> Option<SigningKey> {
    let b64 = key_entry().ok()?.get_password().ok()?;
    let bytes: [u8; 32] = B64.decode(b64).ok()?.try_into().ok()?;
    Some(SigningKey::from_bytes(&bytes))
}

/// Headers that prove this laptop sent exactly this request, just now, once.
fn sign(key: &SigningKey, device_id: &str, method: &str, path: &str, body: &[u8]) -> [(&'static str, String); 4] {
    let ts = now().to_string();
    let mut n = [0u8; 16];
    OsRng.fill_bytes(&mut n);
    let nonce: String = n.iter().map(|b| format!("{b:02x}")).collect();
    let body_hash: String = Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
    let data = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash}");
    let sig = B64.encode(key.sign(data.as_bytes()).to_bytes());
    [("x-device-id", device_id.to_string()), ("x-timestamp", ts), ("x-nonce", nonce), ("x-signature", sig)]
}

/// The relay must be https (plain http only for this same computer, for tests).
fn valid_url(url: &str) -> bool {
    let local = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    (url.starts_with("https://") || local) && url.len() < 200 && !url.contains(char::is_whitespace) && !url.contains('@')
}

async fn bridge_loop(app: AppHandle, sh: Arc<Shared>) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("android-pilot-agent/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client");
    let mut fails: u32 = 0;
    loop {
        let settings = load_settings(&app);
        let key = load_key();
        let wait = match (settings.relay_url.is_empty() || settings.device_id.is_empty(), key) {
            (false, Some(key)) => {
                if sh.bridge.lock().unwrap().state != "connected" {
                    set_bridge(&sh, "connecting", "", false);
                }
                let base = settings.relay_url.trim_end_matches('/');
                let mut req = client.get(format!("{base}/api/agent/ping"));
                for (k, v) in sign(&key, &settings.device_id, "GET", "/api/agent/ping", b"") {
                    req = req.header(k, v);
                }
                match req.send().await {
                    Ok(r) if r.status().is_success() => {
                        fails = 0;
                        set_bridge(&sh, "connected", "", true);
                        15
                    }
                    Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 403 => {
                        fails += 1;
                        set_bridge(&sh, "error", "The relay does not know this laptop (it may have been removed). Pair it again in Settings.", false);
                        60
                    }
                    Ok(r) if r.status().as_u16() == 404 => {
                        fails += 1;
                        set_bridge(&sh, "error", "The relay answered but has no phone bridge yet (HTTP 404).", false);
                        60
                    }
                    Ok(r) => {
                        fails += 1;
                        set_bridge(&sh, "error", &format!("The relay answered with HTTP {}.", r.status().as_u16()), false);
                        (15u64 << fails.min(3)).min(120)
                    }
                    Err(e) => {
                        fails += 1;
                        let why = if e.is_timeout() { "The relay did not answer in time." } else if e.is_connect() { "Cannot reach the relay (offline?)." } else { "The connection failed." };
                        set_bridge(&sh, "error", why, false);
                        (15u64 << fails.min(3)).min(120)
                    }
                }
            }
            _ => {
                set_bridge(&sh, "not_configured", "Pair this laptop with a code from your dashboard in Settings.", false);
                5
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {},
            _ = sh.wake.notified() => {},
        }
    }
}

#[derive(Serialize)]
struct Status {
    version: String,
    os: String,
    bridge: Bridge,
    relay_url: String,
    name: String,
    paired: bool,
    device_id: String,
}

#[tauri::command]
fn get_status(app: AppHandle, sh: Sh) -> Status {
    let s = load_settings(&app);
    let bridge = sh.bridge.lock().unwrap().clone();
    Status {
        version: env!("CARGO_PKG_VERSION").into(),
        os: std::env::consts::OS.into(),
        bridge,
        relay_url: s.relay_url,
        name: s.name,
        paired: !s.device_id.is_empty() && load_key().is_some(),
        device_id: s.device_id,
    }
}

#[tauri::command]
fn get_logs(sh: Sh) -> Vec<Line> {
    sh.logs.lock().unwrap().iter().cloned().collect()
}

#[tauri::command]
fn clear_logs(sh: Sh) {
    sh.logs.lock().unwrap().clear();
    if let Some(p) = sh.log_file.lock().unwrap().clone() {
        let _ = std::fs::write(p, "");
    }
}

/// Pairs this laptop: makes a new key pair here, sends only the public key plus the one-time code, keeps the private key in the keychain.
#[tauri::command]
async fn pair_device(app: AppHandle, sh: Sh<'_>, relay_url: String, name: String, code: String) -> Result<(), String> {
    let url = relay_url.trim().trim_end_matches('/').to_string();
    if !valid_url(&url) {
        return Err("The relay address must start with https://".into());
    }
    let name: String = name.trim().chars().take(40).collect();
    let code: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase();
    if code.len() != 10 {
        return Err("The pairing code has 10 letters and numbers, like ABCDE-23456.".into());
    }
    let key = SigningKey::generate(&mut OsRng);
    let public = B64.encode(key.verifying_key().to_bytes());
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).user_agent(format!("android-pilot-agent/{}", env!("CARGO_PKG_VERSION"))).build().map_err(|e| e.to_string())?;
    let res = client
        .post(format!("{url}/api/agent/pair"))
        .json(&serde_json::json!({ "code": code, "publicKey": public, "name": name }))
        .send()
        .await
        .map_err(|_| "Cannot reach the relay. Check the address and your internet.".to_string())?;
    let status = res.status().as_u16();
    if status != 200 {
        log(&sh, "warn", &format!("Pairing failed (HTTP {status})."));
        return Err(match status {
            401 => "That code is wrong or has expired. Make a new one on the dashboard.",
            429 => "Too many tries. Wait a few minutes.",
            409 => "This relay already has the maximum number of laptops.",
            _ => "The relay refused the pairing.",
        }
        .into());
    }
    let body: serde_json::Value = res.json().await.map_err(|_| "Unexpected answer from the relay.".to_string())?;
    let device_id = body["deviceId"].as_str().filter(|d| d.len() == 16 && d.chars().all(|c| c.is_ascii_hexdigit())).ok_or("Unexpected answer from the relay.")?.to_string();
    key_entry()?.set_password(&B64.encode(key.to_bytes())).map_err(|e| format!("Could not store the key in the system keychain: {e}"))?;
    let path = settings_path(&app).ok_or("No settings folder")?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&path, serde_json::to_string_pretty(&Settings { relay_url: url, name, device_id: device_id.clone() }).unwrap()).map_err(|e| e.to_string())?;
    log(&sh, "info", &format!("Paired as device {device_id}. The private key stays in the system keychain."));
    sh.wake.notify_one();
    Ok(())
}

/// Forgets this laptop's identity here. (Also remove it on the dashboard so the relay stops trusting it.)
#[tauri::command]
fn forget_connection(app: AppHandle, sh: Sh) {
    if let Ok(e) = key_entry() {
        let _ = e.delete_credential();
    }
    if let Some(p) = settings_path(&app) {
        let _ = std::fs::remove_file(p);
    }
    log(&sh, "info", "Connection forgotten: the private key was removed from the keychain.");
    sh.wake.notify_one();
}

#[derive(Serialize)]
struct Phone {
    serial: String,
    model: String,
    state: String,
}

fn adb_path() -> String {
    let mut candidates: Vec<PathBuf> = vec![];
    if cfg!(windows) {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(PathBuf::from(local).join("Android/Sdk/platform-tools/adb.exe"));
        }
    } else {
        candidates.push("/opt/homebrew/bin/adb".into());
        candidates.push("/usr/local/bin/adb".into());
        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(home).join("Library/Android/sdk/platform-tools/adb"));
        }
    }
    candidates.into_iter().find(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "adb".into())
}

#[tauri::command]
fn list_phones() -> Result<Vec<Phone>, String> {
    let mut cmd = std::process::Command::new(adb_path());
    cmd.args(["devices", "-l"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    let out = cmd.output().map_err(|_| "adb was not found. Install Android platform-tools.".to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            if parts.len() < 2 {
                return None;
            }
            let model = parts.iter().find_map(|p| p.strip_prefix("model:")).unwrap_or("Android phone").replace('_', " ");
            Some(Phone { serial: parts[0].into(), model, state: parts[1].into() })
        })
        .collect())
}

#[derive(Serialize)]
struct UpdateInfo {
    available: bool,
    version: String,
    notes: String,
}

#[tauri::command]
async fn check_update(app: AppHandle, sh: Sh<'_>) -> Result<UpdateInfo, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    match updater.check().await {
        Ok(Some(u)) => {
            log(&sh, "info", &format!("Update {} is available.", u.version));
            Ok(UpdateInfo { available: true, version: u.version.clone(), notes: u.body.clone().unwrap_or_default() })
        }
        Ok(None) => {
            log(&sh, "info", "Checked for updates: this is the latest version.");
            Ok(UpdateInfo { available: false, version: env!("CARGO_PKG_VERSION").into(), notes: String::new() })
        }
        Err(e) => {
            log(&sh, "warn", &format!("Update check failed: {e}"));
            Err("Could not check for updates. Is the update address set up and are you online?".into())
        }
    }
}

#[tauri::command]
async fn install_update(app: AppHandle, sh: Sh<'_>) -> Result<(), String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    let update = updater.check().await.map_err(|e| e.to_string())?.ok_or("No update available.")?;
    log(&sh, "info", &format!("Downloading update {}…", update.version));
    update.download_and_install(|_, _| {}, || {}).await.map_err(|e| {
        log(&sh, "warn", &format!("Update failed: {e}"));
        "The update could not be installed. Nothing was changed.".to_string()
    })?;
    log(&sh, "info", "Update installed. Restarting.");
    app.restart()
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let log_file = app.path().app_log_dir().ok().map(|d| {
                let _ = std::fs::create_dir_all(&d);
                let f = d.join("agent.log");
                if std::fs::metadata(&f).map(|m| m.len() > MAX_LOG_FILE).unwrap_or(false) {
                    let _ = std::fs::rename(&f, d.join("agent.old.log"));
                }
                f
            });
            let sh = Arc::new(Shared {
                bridge: Mutex::new(Bridge { state: "connecting".into(), detail: String::new(), last_ok: None }),
                logs: Mutex::new(VecDeque::new()),
                log_file: Mutex::new(log_file),
                wake: tokio::sync::Notify::new(),
            });
            log(&sh, "info", &format!("Agent {} started on {}.", env!("CARGO_PKG_VERSION"), std::env::consts::OS));
            app.manage(sh.clone());
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(bridge_loop(handle, sh));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![get_status, get_logs, clear_logs, pair_device, forget_connection, list_phones, check_update, install_update])
        .run(tauri::generate_context!())
        .expect("error while running the agent");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live check against a relay: RELAY=http://127.0.0.1:3300 CODE=XXXXX-XXXXX cargo test relay -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn relay_pair_and_signed_ping() {
        let relay = std::env::var("RELAY").unwrap();
        let code: String = std::env::var("CODE").unwrap().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let key = SigningKey::generate(&mut OsRng);
        let c = reqwest::Client::new();
        let pair = |code: String| {
            let public = B64.encode(key.verifying_key().to_bytes());
            c.post(format!("{relay}/api/agent/pair")).json(&serde_json::json!({"code": code, "publicKey": public, "name": "Test laptop"})).send()
        };
        let r = pair(code.clone()).await.unwrap();
        assert_eq!(r.status().as_u16(), 200, "pair");
        let id = r.json::<serde_json::Value>().await.unwrap()["deviceId"].as_str().unwrap().to_string();
        assert_eq!(pair(code).await.unwrap().status().as_u16(), 401, "a code works only once");
        let ping = |path: &str, headers: &[(&str, String)]| {
            let mut req = c.get(format!("{relay}{path}"));
            for (k, v) in headers {
                req = req.header(*k, v);
            }
            req.send()
        };
        let h = sign(&key, &id, "GET", "/api/agent/ping", b"");
        let ok = ping("/api/agent/ping", &h).await.unwrap();
        assert_eq!(ok.status().as_u16(), 200, "signed ping");
        assert_eq!(ping("/api/agent/ping", &h).await.unwrap().status().as_u16(), 401, "replay must fail");
        let h2 = sign(&key, &id, "GET", "/api/agent/ping", b"");
        assert_eq!(ping("/api/agent/ping?x=1", &h2).await.unwrap().status().as_u16(), 401, "changed path must fail");
        let other = SigningKey::generate(&mut OsRng);
        let h3 = sign(&other, &id, "GET", "/api/agent/ping", b"");
        assert_eq!(ping("/api/agent/ping", &h3).await.unwrap().status().as_u16(), 401, "wrong key must fail");
        assert_eq!(ping("/api/agent/ping", &[]).await.unwrap().status().as_u16(), 401, "no headers must fail");
        println!("device {id}: all checks passed");
    }
}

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
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
use tokio::io::AsyncWriteExt;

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
    #[serde(default)]
    clips_root: String,
    /// True when the owner of this laptop has switched off remote scans and screenshots (default: allowed).
    #[serde(default)]
    remote_off: bool,
    /// True when the owner of this laptop lets the dashboard learn and post on its phones (default: not allowed).
    #[serde(default)]
    remote_posting: bool,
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

/// The key is read from the keychain once and kept in memory, so macOS asks for permission once, not on every status check.
/// A refusal is remembered for five minutes so the prompt doesn't keep popping up.
static KEY_CACHE: Mutex<Option<(Option<SigningKey>, u64)>> = Mutex::new(None);

fn load_key() -> Option<SigningKey> {
    let mut cache = KEY_CACHE.lock().ok()?;
    if let Some((key, at)) = cache.as_ref() {
        if key.is_some() || now().saturating_sub(*at) < 300 {
            return key.clone();
        }
    }
    let key = (|| {
        let b64 = key_entry().ok()?.get_password().ok()?;
        let bytes: [u8; 32] = B64.decode(b64).ok()?.try_into().ok()?;
        Some(SigningKey::from_bytes(&bytes))
    })();
    *cache = Some((key.clone(), now()));
    key
}

fn remember_key(key: Option<SigningKey>) {
    if let Ok(mut c) = KEY_CACHE.lock() {
        *c = Some((key, now()));
    }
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
                let phones = phone_report(&app).await;
                let body = serde_json::json!({ "version": env!("CARGO_PKG_VERSION"), "os": std::env::consts::OS, "phones": phones }).to_string();
                match signed_post(&client, base, &key, &settings.device_id, "/api/agent/report", body).await {
                    Ok(r) if r.status().is_success() => {
                        fails = 0;
                        set_bridge(&sh, "connected", "", true);
                        let jobs = r.json::<serde_json::Value>().await.ok().and_then(|v| v["commands"].as_array().cloned()).unwrap_or_default();
                        for job in jobs.iter().take(4) {
                            run_job(&app, &client, base, &key, &settings, &sh, job).await;
                        }
                        sync_transfers(&client, clips_root(&app, &settings), &sh, &settings, &key).await;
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
    clips_root: String,
    remote_allowed: bool,
    remote_posting: bool,
}

#[tauri::command]
fn get_status(app: AppHandle, sh: Sh) -> Status {
    let s = load_settings(&app);
    let bridge = sh.bridge.lock().unwrap().clone();
    let root = clips_root(&app, &s).to_string_lossy().into_owned();
    Status {
        version: env!("CARGO_PKG_VERSION").into(),
        os: std::env::consts::OS.into(),
        bridge,
        relay_url: s.relay_url,
        name: s.name,
        paired: !s.device_id.is_empty() && load_key().is_some(),
        device_id: s.device_id.clone(),
        clips_root: root,
        remote_allowed: !s.remote_off,
        remote_posting: s.remote_posting,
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
    remember_key(Some(key.clone()));
    let path = settings_path(&app).ok_or("No settings folder")?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&path, serde_json::to_string_pretty(&Settings { relay_url: url, name, device_id: device_id.clone(), clips_root: load_settings(&app).clips_root, remote_off: load_settings(&app).remote_off, remote_posting: load_settings(&app).remote_posting }).unwrap()).map_err(|e| e.to_string())?;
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
    remember_key(None);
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

/// Where the app keeps its own copy of Google's platform-tools (inside the app's data folder: no admin rights, removed with the app).
fn tools_dir(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_local_data_dir().ok().map(|d| d.join("platform-tools"))
}

fn bundled_adb(app: &AppHandle) -> Option<PathBuf> {
    let p = tools_dir(app)?.join("platform-tools").join(if cfg!(windows) { "adb.exe" } else { "adb" });
    p.is_file().then_some(p)
}

fn adb_path(app: &AppHandle) -> String {
    if let Some(p) = bundled_adb(app) {
        return p.to_string_lossy().into_owned();
    }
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

fn adb_command(app: &AppHandle) -> std::process::Command {
    let cmd = std::process::Command::new(adb_path(app));
    #[cfg(windows)]
    let mut cmd = cmd;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    cmd
}

#[derive(Serialize)]
struct AdbStatus {
    found: bool,
    bundled: bool,
    version: String,
    path: String,
}

#[tauri::command]
fn adb_status(app: AppHandle) -> AdbStatus {
    let bundled = bundled_adb(&app).is_some();
    let path = adb_path(&app);
    match adb_command(&app).arg("version").output() {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout).to_string();
            let version = text.lines().find_map(|l| l.strip_prefix("Version ")).unwrap_or("").trim().to_string();
            AdbStatus { found: true, bundled, version, path }
        }
        _ => AdbStatus { found: false, bundled: false, version: String::new(), path: String::new() },
    }
}

const TOOLS_BASE: &str = "https://dl.google.com/android/repository/";

fn xml_tag<'a>(s: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let i = s.find(&open)?;
    let rest = &s[i..];
    let start = rest.find('>')? + 1;
    let end = rest.find(&format!("</{tag}>"))?;
    rest.get(start..end).map(str::trim)
}

/// (file name, sha1, size, version) of the newest STABLE platform-tools archive for this OS ("windows" or "macosx") in Google's repository list.
fn pick_archive(xml: &str, host_os: &str) -> Option<(String, String, u64, String)> {
    let mut best: Option<((u32, u32, u32), &str)> = None;
    for pkg in xml.split("<remotePackage path=\"platform-tools\">").skip(1) {
        let pkg = pkg.split("</remotePackage>").next()?;
        if !pkg.contains("<channelRef ref=\"channel-0\"/>") {
            continue; // channel-0 is the stable channel; the others are previews
        }
        let num = |t: &str| xml_tag(pkg, t).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
        let rev = (num("major"), num("minor"), num("micro"));
        if best.map_or(true, |(b, _)| rev > b) {
            best = Some((rev, pkg));
        }
    }
    let ((major, minor, micro), pkg) = best?;
    let marker = format!("<host-os>{host_os}</host-os>");
    let archive = pkg.split("<archive>").skip(1).find(|a| a.contains(&marker))?;
    let url = xml_tag(archive, "url")?.to_string();
    let sha1 = xml_tag(archive, "checksum")?.to_lowercase();
    let size = xml_tag(archive, "size")?.parse().ok()?;
    if url.contains('/') || url.contains("..") || !url.ends_with(".zip") || sha1.len() != 40 || !sha1.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((url, sha1, size, format!("{major}.{minor}.{micro}")))
}

fn extract_zip(zip_path: &std::path::Path, dest: &std::path::Path) -> Result<(), String> {
    let file = std::fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let Some(rel) = entry.enclosed_name() else { return Err("The download contains an unsafe path, so it was not installed.".into()) };
        let out = dest.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut f = std::fs::File::create(&out).map_err(|e| e.to_string())?;
        std::io::copy(&mut entry, &mut f).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode & 0o755 | 0o600));
        }
    }
    Ok(())
}

/// Downloads Google's official platform-tools (adb) into the app's own data folder after checking the SHA-1 Google publishes for it.
#[tauri::command]
async fn install_platform_tools(app: AppHandle, sh: Sh<'_>) -> Result<AdbStatus, String> {
    let host_os = if cfg!(windows) { "windows" } else { "macosx" };
    let dir = tools_dir(&app).ok_or("No app data folder.")?;
    let client = reqwest::Client::builder().timeout(Duration::from_secs(600)).build().map_err(|e| e.to_string())?;
    log(&sh, "info", "Looking up the latest Android platform-tools…");
    let xml = client.get(format!("{TOOLS_BASE}repository2-3.xml")).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("Could not reach Google's download server: {e}"))?
        .text().await.map_err(|e| e.to_string())?;
    let (file, sha1_hex, size, version) = pick_archive(&xml, host_os).ok_or("Google's list had no platform-tools for this computer.")?;
    log(&sh, "info", &format!("Downloading platform-tools {version} ({} MB)…", size / 1_000_000));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let part = dir.join("download.zip.part");
    let mut resp = client.get(format!("{TOOLS_BASE}{file}")).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("Download failed: {e}"))?;
    let mut out = tokio::fs::File::create(&part).await.map_err(|e| e.to_string())?;
    let mut hasher = sha1::Sha1::new();
    let mut got: u64 = 0;
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("Download failed: {e}"))? {
        got += chunk.len() as u64;
        if got > size + 1_000_000 {
            let _ = std::fs::remove_file(&part);
            return Err("The download was larger than Google's list says, so it was stopped.".into());
        }
        sha1::Digest::update(&mut hasher, &chunk);
        out.write_all(&chunk).await.map_err(|e| e.to_string())?;
    }
    out.flush().await.map_err(|e| e.to_string())?;
    drop(out);
    let digest: String = sha1::Digest::finalize(hasher).iter().map(|b| format!("{b:02x}")).collect();
    if got != size || digest != sha1_hex {
        let _ = std::fs::remove_file(&part);
        log(&sh, "error", "The platform-tools download did not match Google's checksum, so it was not installed.");
        return Err("The download did not match Google's checksum, so nothing was installed. Try again.".into());
    }
    log(&sh, "info", "Download verified. Installing…");
    let staging = dir.join("staging");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let unpacked = extract_zip(&part, &staging);
    let _ = std::fs::remove_file(&part);
    if let Err(e) = unpacked {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    let fresh = staging.join("platform-tools");
    if !fresh.join(if cfg!(windows) { "adb.exe" } else { "adb" }).is_file() {
        let _ = std::fs::remove_dir_all(&staging);
        return Err("The download did not contain adb.".into());
    }
    let current = dir.join("platform-tools");
    if current.exists() {
        let _ = adb_command(&app).arg("kill-server").output(); // release the old files first
        std::fs::remove_dir_all(&current).map_err(|e| format!("Could not replace the old copy: {e}"))?;
    }
    std::fs::rename(&fresh, &current).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&staging);
    log(&sh, "info", &format!("Platform-tools {version} installed in the app's own folder."));
    Ok(adb_status(app))
}

#[tauri::command]
fn list_phones(app: AppHandle) -> Result<Vec<Phone>, String> {
    let mut cmd = adb_command(&app);
    cmd.args(["devices", "-l"]);
    let out = cmd.output().map_err(|_| "adb was not found. Use “Install” in the Android tools card.".to_string())?;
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

// ---- Automation: the same Python scripts as the main Mac, run on this laptop ---------------------------------------------------
// The scripts are embedded in the app (so they always match this version). Python is a small pinned download kept in the app's own
// folder, checked against a fixed SHA-256. Nothing runs unless the owner of this laptop turned on "Allow remote learning and posting".
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const PYTHON_FILE: (&str, &str) = ("cpython-3.12.16%2B20261215-aarch64-apple-darwin-install_only_stripped.tar.gz", "608715a9847420a9928bdf8d2fb8138b85fdd688880a5f957c25513160597255");
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const PYTHON_FILE: (&str, &str) = ("cpython-3.12.16%2B20261215-x86_64-apple-darwin-install_only_stripped.tar.gz", "c6383b7e07bfda82bde259e716b1a66b57e794601bc883c4a60a14d5685fa995");
#[cfg(windows)]
const PYTHON_FILE: (&str, &str) = ("cpython-3.12.16%2B20261215-x86_64-pc-windows-msvc-install_only_stripped.tar.gz", "51ce1061f62891598a63d3adefd55d4e6381ac82f2d2dbc7fe352511789831da");
const PYTHON_BASE: &str = "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/";

const SCRIPT_PORTABLE: &str = include_str!("../../scripts/portable.py");
const SCRIPT_PERSONA: &str = include_str!("../../scripts/phone_persona.py");
const SCRIPT_POST_REEL: &str = include_str!("../../scripts/post_reel.py");
const SCRIPT_REMOTE_POST: &str = include_str!("../../scripts/remote_post.py");

fn python_exe(app: &AppHandle) -> Option<PathBuf> {
    let root = app.path().app_local_data_dir().ok()?.join("python").join("python");
    let exe = if cfg!(windows) { root.join("python.exe") } else { root.join("bin").join("python3") };
    exe.is_file().then_some(exe)
}

async fn ensure_python(app: &AppHandle, sh: &Shared) -> Result<PathBuf, String> {
    if let Some(p) = python_exe(app) {
        return Ok(p);
    }
    let base = app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("python");
    log(sh, "info", "Downloading Python for the automation scripts (about 20 MB, once)…");
    let client = reqwest::Client::builder().timeout(Duration::from_secs(600)).build().map_err(|e| e.to_string())?;
    let bytes = client.get(format!("{PYTHON_BASE}{}", PYTHON_FILE.0)).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("Python download failed: {e}"))?.bytes().await.map_err(|e| format!("Python download failed: {e}"))?;
    let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if digest != PYTHON_FILE.1 {
        log(sh, "error", "The Python download did not match its checksum, so it was not installed.");
        return Err("The Python download did not match its checksum, so nothing was installed.".into());
    }
    let staging = base.with_file_name("python-staging");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let data = bytes.to_vec();
    let st = staging.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(data));
        tar::Archive::new(gz).unpack(&st).map_err(|e| format!("Could not unpack Python: {e}"))
    })
    .await
    .map_err(|e| e.to_string())??;
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    std::fs::rename(staging.join("python"), base.join("python")).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&staging);
    python_exe(app).ok_or_else(|| "Python was unpacked but not found.".to_string())
}

/// Runs one of the embedded scripts with this laptop's own Python and adb, for one phone (ANDROID_SERIAL). State lives in the app's folder.
/// Returns (exit code, stdout, stderr).
fn run_script_raw(app: &AppHandle, python: &std::path::Path, script: &str, args: &[&str], serial: Option<&str>, timeout_s: u64) -> Result<(i32, String, String), String> {
    let data = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let dir = data.join("scripts");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for (name, text) in [("portable.py", SCRIPT_PORTABLE), ("phone_persona.py", SCRIPT_PERSONA), ("post_reel.py", SCRIPT_POST_REEL), ("remote_post.py", SCRIPT_REMOTE_POST)] {
        std::fs::write(dir.join(name), text).map_err(|e| e.to_string())?;
    }
    let state = data.join("state");
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    let adb = adb_path(app);
    let path_var = match std::path::Path::new(&adb).parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(d) => format!("{}{}{}", d.display(), if cfg!(windows) { ";" } else { ":" }, std::env::var("PATH").unwrap_or_default()),
        None => std::env::var("PATH").unwrap_or_default(),
    };
    let mut cmd = std::process::Command::new(python);
    cmd.arg(dir.join(script)).args(args).current_dir(&dir).env("PATH", path_var).env("POSTING_STATE_DIR", &state).env("PYTHONDONTWRITEBYTECODE", "1").env("PYTHONIOENCODING", "utf-8")
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    if let Some(sn) = serial {
        cmd.env("ANDROID_SERIAL", sn);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| format!("Could not start Python: {e}"))?;
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed().as_secs() > timeout_s => {
                let _ = child.kill();
                return Err("It took too long and was stopped.".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(400)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok((out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string()))
}

fn run_script(app: &AppHandle, python: &std::path::Path, script: &str, args: &[&str], timeout_s: u64) -> Result<String, String> {
    let (code, out, err) = run_script_raw(app, python, script, args, None, timeout_s)?;
    if code == 0 { Ok(out) } else { Err(format!("{}{}", out.lines().last().unwrap_or(""), err.lines().last().unwrap_or("")).trim().to_string()) }
}

/// The whole of a "post" job: validate everything the dashboard sent, then run the same poster the main Mac uses. Dry run = stop before Share.
async fn post_job(app: &AppHandle, sh: &Shared, settings: &Settings, serial: &str, args: &serde_json::Value) -> (bool, String) {
    let rel = args["clip"].as_str().unwrap_or("");
    let caption = args["caption"].as_str().unwrap_or("");
    let profile = args["profile"].as_u64().unwrap_or(0);
    let dry = args["dry"].as_bool().unwrap_or(true);
    let video = rel.rsplit('.').next().map(|e| e.to_lowercase()).unwrap_or_default();
    if clean_path(rel).is_none() || !["mp4", "mov", "m4v"].contains(&video.as_str()) {
        return (false, "That clip name is not allowed.".into());
    }
    if caption.chars().count() > 2200 || caption.chars().any(|c| c.is_control() && c != '\n') || !(profile == 1 || profile == 2) {
        return (false, "The caption or profile was not valid.".into());
    }
    let root = clips_root(app, settings);
    let full = root.join(rel);
    let inside = match (std::fs::canonicalize(&root), std::fs::canonicalize(&full)) {
        (Ok(r), Ok(f)) => f.starts_with(r) && f.is_file(),
        _ => false,
    };
    if !inside {
        return (false, "That clip is not on this laptop yet. Send it to the laptop first.".into());
    }
    let python = match ensure_python(app, sh).await {
        Ok(p) => p,
        Err(e) => return (false, e),
    };
    let (a, ser, cap) = (app.clone(), serial.to_string(), caption.to_string());
    let full_s = full.to_string_lossy().into_owned();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let prof = profile.to_string();
        let mut argv: Vec<&str> = vec![&full_s, "--caption", &cap, "--profile", &prof];
        if !dry {
            argv.push("--share");
        }
        run_script_raw(&a, &python, "remote_post.py", &argv, Some(&ser), 900)
    })
    .await;
    match res {
        Ok(Ok((0, out, _))) => {
            let last = out.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().chars().take(160).collect::<String>();
            (true, if dry { format!("Dry run done. Nothing was posted. {last}") } else { format!("Posted. {last}") })
        }
        Ok(Ok((3, _, err))) => (false, format!("Nothing was posted. {}", err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().chars().take(160).collect::<String>())),
        Ok(Ok((_, _, err))) => (false, format!("It stopped after Share was tapped. Check the profile on the phone before trying again. {}", err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().chars().take(120).collect::<String>())),
        Ok(Err(e)) => (false, e),
        Err(e) => (false, e.to_string()),
    }
}

/// "Learn this phone": opens Instagram once per profile and records the buttons and account names, then returns the saved profile.
async fn learn_phone(app: &AppHandle, sh: &Shared, serial: &str) -> Result<serde_json::Value, String> {
    let python = ensure_python(app, sh).await?;
    let (a, py, ser) = (app.clone(), python, serial.to_string());
    tauri::async_runtime::spawn_blocking(move || {
        run_script(&a, &py, "phone_persona.py", &["--learn", "--serial", &ser], 300)?;
        let shown = run_script(&a, &py, "phone_persona.py", &["--show", "--serial", &ser], 60)?;
        serde_json::from_str::<serde_json::Value>(&shown).map_err(|_| "The learn step did not produce a profile.".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn set_remote_posting(app: AppHandle, sh: Sh, allowed: bool) -> Result<(), String> {
    let mut s = load_settings(&app);
    s.remote_posting = allowed;
    let path = settings_path(&app).ok_or("No settings folder")?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&path, serde_json::to_string_pretty(&s).unwrap()).map_err(|e| e.to_string())?;
    log(&sh, "info", if allowed { "The dashboard may now learn and post on phones plugged into this laptop." } else { "Remote learning and posting is switched off." });
    Ok(())
}

// ---- Phones and remote jobs -------------------------------------------------------------------------------------------------
// The dashboard can ask for exactly two read-only jobs on a phone plugged into this laptop: "scan" and "screenshot". Nothing else
// is ever run: the job name must be one of these two, and the phone must be one this laptop's own adb lists right now.

fn adb_run(app: &AppHandle, args: &[&str]) -> Option<Vec<u8>> {
    let out = adb_command(app).args(args).output().ok()?;
    out.status.success().then_some(out.stdout)
}

fn adb_text(app: &AppHandle, serial: &str, shell: &str) -> String {
    adb_run(app, &["-s", serial, "shell", shell]).map(|b| String::from_utf8_lossy(&b).trim().to_string()).unwrap_or_default()
}

fn plain(s: &str, max: usize) -> String {
    s.chars().filter(|c| c.is_alphanumeric() || " ._:()+-".contains(*c)).take(max).collect()
}

fn size_of(text: &str) -> Option<(u32, u32)> {
    let last = text.lines().last()?.rsplit(':').next()?.trim().to_string();
    let (w, h) = last.split_once('x')?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

/// Phones this laptop sees, with a few facts about each ready one (model, Android version, screen, battery).
fn phones_now(app: &AppHandle) -> Vec<serde_json::Value> {
    let Ok(list) = list_phones(app.clone()) else { return vec![] };
    list.into_iter()
        .take(8)
        .map(|p| {
            let mut v = serde_json::json!({ "serial": p.serial, "model": plain(&p.model, 40), "state": plain(&p.state, 20) });
            if p.state == "device" {
                v["android"] = plain(&adb_text(app, &p.serial, "getprop ro.build.version.release"), 12).into();
                if let Some((w, h)) = size_of(&adb_text(app, &p.serial, "wm size")) {
                    v["width"] = w.into();
                    v["height"] = h.into();
                }
                if let Some(d) = adb_text(app, &p.serial, "wm density").lines().last().and_then(|l| l.rsplit(':').next()).and_then(|n| n.trim().parse::<u32>().ok()) {
                    v["density"] = d.into();
                }
                let level = adb_text(app, &p.serial, "dumpsys battery").lines().find_map(|l| l.trim().strip_prefix("level:").and_then(|n| n.trim().parse::<u32>().ok()));
                if let Some(b) = level {
                    v["battery"] = b.into();
                }
            }
            v
        })
        .collect()
}

async fn phone_report(app: &AppHandle) -> Vec<serde_json::Value> {
    let app = app.clone();
    match tokio::time::timeout(Duration::from_secs(25), tauri::async_runtime::spawn_blocking(move || phones_now(&app))).await {
        Ok(Ok(v)) => v,
        _ => vec![],
    }
}

/// What this phone looks like, read-only: model, Android version, screen, which Android users have Instagram (original + clone).
fn scan_phone(app: &AppHandle, serial: &str) -> serde_json::Value {
    let prop = |k: &str| plain(&adb_text(app, serial, &format!("getprop {k}")), 40);
    let (w, h) = size_of(&adb_text(app, serial, "wm size")).unwrap_or((0, 0));
    let density = adb_text(app, serial, "wm density").lines().last().and_then(|l| l.rsplit(':').next()).and_then(|n| n.trim().parse::<u32>().ok()).unwrap_or(0);
    let users: Vec<u32> = adb_text(app, serial, "pm list users").lines().filter_map(|l| l.split("UserInfo{").nth(1)?.split(':').next()?.parse().ok()).collect();
    let profiles: Vec<serde_json::Value> = users
        .iter()
        .take(6)
        .filter(|u| adb_text(app, serial, &format!("pm list packages --user {u} com.instagram.android")).contains("com.instagram.android"))
        .map(|u| serde_json::json!({ "user": u, "instagram": true }))
        .collect();
    let keyboard = adb_text(app, serial, "pm list packages com.android.adbkeyboard").contains("adbkeyboard");
    serde_json::json!({
        "manufacturer": prop("ro.product.manufacturer"), "model": prop("ro.product.model"), "android": prop("ro.build.version.release"), "sdk": prop("ro.build.version.sdk"),
        "width": w, "height": h, "density": density, "profiles": profiles, "adbKeyboard": keyboard, "learnedAt": now(),
    })
}

async fn run_job(app: &AppHandle, client: &reqwest::Client, base: &str, key: &SigningKey, settings: &Settings, sh: &Shared, job: &serde_json::Value) {
    let (id, kind, serial) = (job["id"].as_str().unwrap_or(""), job["kind"].as_str().unwrap_or(""), job["serial"].as_str().unwrap_or(""));
    let id_ok = id.len() == 16 && id.chars().all(|c| c.is_ascii_hexdigit());
    if !id_ok || !["scan", "screenshot", "learn", "post"].contains(&kind) {
        log(sh, "warn", "Ignored a request this app does not support.");
        return;
    }
    let result = |ok: bool, message: &str, persona: Option<serde_json::Value>| {
        let mut b = serde_json::json!({ "id": id, "ok": ok, "message": message });
        if let Some(p) = persona {
            b["persona"] = p;
        }
        b.to_string()
    };
    let known = {
        let a = app.clone();
        tauri::async_runtime::spawn_blocking(move || list_phones(a).unwrap_or_default()).await.unwrap_or_default()
    };
    let Some(phone) = known.iter().find(|p| p.serial == serial && p.state == "device") else {
        let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(false, "That phone is not connected to this laptop.", None)).await;
        return;
    };
    if settings.remote_off {
        log(sh, "info", &format!("Refused a {kind} request for {}: remote requests are switched off here.", phone.model));
        let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(false, "Remote requests are switched off on this laptop.", None)).await;
        return;
    }
    if kind == "post" {
        let dry = job["args"]["dry"].as_bool().unwrap_or(true);
        if !settings.remote_posting {
            log(sh, "info", &format!("Refused to post on {}: remote learning and posting is switched off here.", phone.model));
            let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(false, "Remote learning and posting is switched off on this laptop. Turn it on in the agent app’s Settings.", None)).await;
            return;
        }
        log(sh, "info", &format!("Dashboard asked to {} a reel on {} (profile {}): {}", if dry { "dry-run" } else { "POST" }, phone.model, job["args"]["profile"], job["args"]["clip"].as_str().unwrap_or("").chars().take(80).collect::<String>()));
        let (ok, msg) = post_job(app, sh, settings, serial, &job["args"]).await;
        log(sh, if ok { "info" } else { "warn" }, &msg);
        let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(ok, &msg, None)).await;
        return;
    }
    if kind == "learn" {
        if !settings.remote_posting {
            log(sh, "info", &format!("Refused to learn {}: remote learning and posting is switched off here.", phone.model));
            let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(false, "Remote learning and posting is switched off on this laptop. Turn it on in the agent app’s Settings.", None)).await;
            return;
        }
        log(sh, "info", &format!("Dashboard asked to learn {}: Instagram will open on the phone.", phone.model));
        match learn_phone(app, sh, serial).await {
            Ok(persona) => {
                let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(true, "Learned.", Some(persona))).await;
                log(sh, "info", "Phone learned.");
            }
            Err(e) => {
                log(sh, "warn", &format!("Learning failed: {e}"));
                let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(false, &format!("Learning failed. {e}"), None)).await;
            }
        }
        return;
    }
    log(sh, "info", &format!("Dashboard asked for a {kind} of {}.", phone.model));
    let serial_owned = serial.to_string();
    if kind == "scan" {
        let a = app.clone();
        let persona = tauri::async_runtime::spawn_blocking(move || scan_phone(&a, &serial_owned)).await.ok();
        let ok = persona.is_some();
        let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(ok, if ok { "Scanned." } else { "The scan failed." }, persona)).await;
        log(sh, "info", if ok { "Phone scanned." } else { "The phone scan failed." });
        return;
    }
    // screenshot
    let a = app.clone();
    let png = tauri::async_runtime::spawn_blocking(move || adb_run(&a, &["-s", &serial_owned, "exec-out", "screencap", "-p"])).await.ok().flatten();
    let Some(png) = png.filter(|b| b.len() > 1000 && b.len() <= 8 * 1024 * 1024 && b.starts_with(&[0x89, b'P', b'N', b'G'])) else {
        let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(false, "Could not capture the screen.", None)).await;
        log(sh, "warn", "Screenshot failed.");
        return;
    };
    let url = match signed_post(client, base, key, &settings.device_id, "/api/agent/shot-url", serde_json::json!({ "id": id }).to_string()).await {
        Ok(r) if r.status().is_success() => r.json::<serde_json::Value>().await.ok().and_then(|v| v["url"].as_str().map(String::from)),
        _ => None,
    };
    let uploaded = match url.filter(|u| storage_ok(u)) {
        Some(u) => matches!(client.put(&u).header("content-type", "image/png").body(png).send().await, Ok(r) if r.status().is_success()),
        None => false,
    };
    let _ = signed_post(client, base, key, &settings.device_id, "/api/agent/result", result(uploaded, if uploaded { "Done." } else { "The upload failed." }, None)).await;
    log(sh, if uploaded { "info" } else { "warn" }, if uploaded { "Screenshot sent to the dashboard." } else { "Screenshot upload failed." });
}

#[tauri::command]
fn set_remote(app: AppHandle, sh: Sh, allowed: bool) -> Result<(), String> {
    let mut s = load_settings(&app);
    s.remote_off = !allowed;
    let path = settings_path(&app).ok_or("No settings folder")?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&path, serde_json::to_string_pretty(&s).unwrap()).map_err(|e| e.to_string())?;
    log(&sh, "info", if allowed { "Remote scans and screenshots are allowed." } else { "Remote scans and screenshots are switched off." });
    Ok(())
}

// ---- ADB Keyboard -----------------------------------------------------------------------------------------------------------
// Posting types captions through the open-source ADB Keyboard app (needed for emoji and non-English text). The person at THIS laptop
// presses the button for one phone; the app downloads the official release, checks it against a fixed SHA-256 and installs it.
const KEYBOARD_URL: &str = "https://github.com/senzhk/ADBKeyBoard/releases/download/v2.4-dev/keyboardservice-debug.apk";
const KEYBOARD_SHA256: &str = "e0d0cf276b710cb34c46121f58720f5285a83ed410b0d45f57a0677b67dc2852";
const KEYBOARD_PACKAGE: &str = "com.android.adbkeyboard";

fn ready_phone(app: &AppHandle, serial: &str) -> Result<(), String> {
    let ok = list_phones(app.clone())?.iter().any(|p| p.serial == serial && p.state == "device");
    if ok { Ok(()) } else { Err("That phone is not connected and ready.".into()) }
}

#[tauri::command]
async fn adb_keyboard_installed(app: AppHandle, serial: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ready_phone(&app, &serial)?;
        Ok(adb_text(&app, &serial, &format!("pm list packages {KEYBOARD_PACKAGE}")).contains(KEYBOARD_PACKAGE))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn install_adb_keyboard(app: AppHandle, sh: Sh<'_>, serial: String) -> Result<String, String> {
    let a = app.clone();
    let s2 = serial.clone();
    tauri::async_runtime::spawn_blocking(move || ready_phone(&a, &s2)).await.map_err(|e| e.to_string())??;
    log(&sh, "info", "Downloading ADB Keyboard…");
    let client = reqwest::Client::builder().timeout(Duration::from_secs(60)).build().map_err(|e| e.to_string())?;
    let bytes = client.get(KEYBOARD_URL).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("Download failed: {e}"))?.bytes().await.map_err(|e| format!("Download failed: {e}"))?;
    let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if bytes.len() > 200_000 || digest != KEYBOARD_SHA256 {
        log(&sh, "error", "The ADB Keyboard download did not match the expected checksum, so it was not installed.");
        return Err("The download did not match the expected checksum, so nothing was installed.".into());
    }
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let apk = dir.join("ADBKeyboard.apk");
    std::fs::write(&apk, &bytes).map_err(|e| e.to_string())?;
    let phone = list_phones(app.clone()).ok().and_then(|l| l.into_iter().find(|p| p.serial == serial)).map(|p| p.model).unwrap_or_default();
    log(&sh, "info", &format!("Installing ADB Keyboard on {phone}. Watch the phone: it may ask you to allow it."));
    let a = app.clone();
    let out = tauri::async_runtime::spawn_blocking(move || {
        let mut cmd = adb_command(&a);
        cmd.args(["-s", &serial, "install", "-r"]).arg(&apk);
        let res = cmd.output();
        let _ = std::fs::remove_file(&apk);
        let text = res.as_ref().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
        let installed = res.map(|o| o.status.success() && text.contains("Success")).unwrap_or(false);
        if installed {
            let _ = adb_run(&a, &["-s", &serial, "shell", &format!("ime enable {KEYBOARD_PACKAGE}/.AdbIME")]); // enabled only, never made the default
        }
        (installed, text)
    })
    .await
    .map_err(|e| e.to_string())?;
    if out.0 {
        log(&sh, "info", "ADB Keyboard installed and enabled.");
        return Ok("Installed. It is enabled but not your default keyboard.".into());
    }
    let why = if out.1.contains("USER_RESTRICTED") || out.1.contains("INSTALL_FAILED_USER") { "The phone blocked it. Turn on “Install via USB” (or “USB debugging (Security settings)”) in Developer options, then try again." } else if out.1.contains("unauthorized") { "The phone has not allowed this laptop. Accept the USB debugging prompt on the phone." } else { "The install did not finish. Look at the phone for a prompt, then try again." };
    log(&sh, "warn", &format!("ADB Keyboard install failed: {}", out.1.lines().last().unwrap_or("").trim()));
    Err(why.into())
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


// ---- Clip transfer -------------------------------------------------------------------------------------------------------
// Clips arrive in the same folder layout as on the Mac, under one clips folder. The agent only ever ADDS files: it never
// overwrites (a name that exists gets " (2)") and never deletes anything on this laptop.

const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;
const EXTS: [&str; 11] = ["mp4", "mov", "m4v", "jpg", "jpeg", "png", "heic", "webp", "mp3", "m4a", "txt"];
const RESERVED: [&str; 8] = ["con", "prn", "aux", "nul", "com1", "com2", "lpt1", "lpt2"]; // Windows device names

fn default_root(app: &AppHandle) -> PathBuf {
    app.path().video_dir().or_else(|_| app.path().home_dir()).unwrap_or_else(|_| PathBuf::from(".")).join("kick-batch")
}

fn clips_root(app: &AppHandle, s: &Settings) -> PathBuf {
    if s.clips_root.is_empty() { default_root(app) } else { PathBuf::from(&s.clips_root) }
}

/// The same rules the relay and the Mac apply: relative, at most 6 parts, nothing hidden or dotted, a known file type.
fn clean_path(p: &str) -> Option<Vec<String>> {
    if p.is_empty() || p.len() > 300 || p.starts_with('/') || p.contains('\\') || p.contains('\0') {
        return None;
    }
    let parts: Vec<&str> = p.split('/').collect();
    if parts.len() > 6 {
        return None;
    }
    for part in &parts {
        let ok_chars = part.chars().all(|c| c.is_alphanumeric() || " ._()+-@,".contains(c));
        let stem = part.split('.').next().unwrap_or("").to_lowercase();
        if part.is_empty() || *part == "." || *part == ".." || part.chars().count() > 120 || part.starts_with('.') || !ok_chars || part.ends_with(' ') || RESERVED.contains(&stem.as_str()) {
            return None;
        }
    }
    let ext = parts.last()?.rsplit('.').next()?.to_lowercase();
    if EXTS.contains(&ext.as_str()) { Some(parts.iter().map(|s| s.to_string()).collect()) } else { None }
}

fn free_name(dest: PathBuf) -> PathBuf {
    if !dest.exists() {
        return dest;
    }
    let stem = dest.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = dest.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for n in 2..1000 {
        let cand = dest.with_file_name(format!("{stem} ({n}){ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    dest.with_file_name(format!("{stem} ({}){ext}", now()))
}

/// Only the relay's signed links to its own storage host are ever fetched or written to.
fn storage_ok(url: &str) -> bool {
    url.strip_prefix("https://")
        .and_then(|r| r.split('/').next())
        .map(|h| h.len() == 57 && h.ends_with(".r2.cloudflarestorage.com") && h[..32].chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

async fn signed_post(client: &reqwest::Client, base: &str, key: &SigningKey, device_id: &str, path: &str, body: String) -> Result<reqwest::Response, reqwest::Error> {
    let mut req = client.post(format!("{base}{path}")).header("content-type", "application/json");
    for (k, v) in sign(key, device_id, "POST", path, body.as_bytes()) {
        req = req.header(k, v);
    }
    req.body(body).send().await
}

/// Downloads what was sent to this laptop, then confirms each file so the relay can delete its temporary copy.
async fn sync_transfers(client: &reqwest::Client, root: PathBuf, sh: &Shared, settings: &Settings, key: &SigningKey) {
    let base = settings.relay_url.trim_end_matches('/').to_string();
    let mut req = client.get(format!("{base}/api/transfer/pending"));
    for (k, v) in sign(key, &settings.device_id, "GET", "/api/transfer/pending", b"") {
        req = req.header(k, v);
    }
    let Ok(res) = req.send().await else { return };
    if !res.status().is_success() {
        return;
    }
    let Ok(body) = res.json::<serde_json::Value>().await else { return };
    for f in body["files"].as_array().cloned().unwrap_or_default() {
        let (id, path, size, url) = (f["id"].as_str().unwrap_or(""), f["path"].as_str().unwrap_or(""), f["size"].as_u64().unwrap_or(0), f["getUrl"].as_str().unwrap_or(""));
        let Some(parts) = clean_path(path) else { log(sh, "warn", "Skipped a file with an unsafe name."); continue };
        if id.len() != 20 || !id.chars().all(|c| c.is_ascii_hexdigit()) || size == 0 || size > MAX_FILE || !storage_ok(url) {
            log(sh, "warn", "Skipped a transfer with unexpected details.");
            continue;
        }
        let mut dest = root.clone();
        for p in &parts {
            dest.push(p);
        }
        let dir = dest.parent().unwrap().to_path_buf();
        if std::fs::create_dir_all(&dir).is_err() {
            log(sh, "warn", "Could not create the clips folder.");
            continue;
        }
        // Follow links: the real folder must still be inside the real clips folder.
        match (std::fs::canonicalize(&dir), std::fs::canonicalize(&root)) {
            (Ok(d), Ok(r)) if d.starts_with(&r) => {}
            _ => { log(sh, "warn", "Skipped: the folder would leave the clips folder."); continue }
        }
        let dest = free_name(dest);
        let part = dir.join(format!(".{}.part", dest.file_name().unwrap().to_string_lossy()));
        log(sh, "info", &format!("Receiving {path}…"));
        let result: Result<(), String> = async {
            let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status().as_u16()));
            }
            let mut out = tokio::fs::File::create(&part).await.map_err(|e| e.to_string())?;
            let mut n: u64 = 0;
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                n += chunk.len() as u64;
                if n > size {
                    return Err("larger than announced".into());
                }
                out.write_all(&chunk).await.map_err(|e| e.to_string())?;
            }
            out.flush().await.map_err(|e| e.to_string())?;
            if n != size {
                return Err("size differs".into());
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) if std::fs::rename(&part, &dest).is_ok() => {
                let _ = signed_post(client, &base, key, &settings.device_id, "/api/transfer/ack", serde_json::json!({ "id": id }).to_string()).await;
                log(sh, "info", &format!("Received {}.", dest.strip_prefix(&root).unwrap_or(&dest).to_string_lossy()));
            }
            other => {
                let _ = std::fs::remove_file(&part);
                log(sh, "warn", &format!("Download failed ({}). Will retry.", other.err().unwrap_or_else(|| "could not save".into())));
            }
        }
    }
}

/// Uploads one file through the relay's signed link and asks the relay to check it arrived intact.
async fn upload_file(client: &reqwest::Client, base: &str, key: &SigningKey, device_id: &str, file: &std::path::Path, rel: &str, size: u64, to: &[&str]) -> Result<(), String> {
    let made = match signed_post(client, base, key, device_id, "/api/transfer/create", serde_json::json!({ "path": rel, "size": size, "to": to }).to_string()).await {
        Ok(r) if r.status().is_success() => r.json::<serde_json::Value>().await.map_err(|_| "bad answer".to_string())?,
        Ok(r) => return Err(format!("the relay refused it, HTTP {}", r.status().as_u16())),
        Err(_) => return Err("could not reach the relay".into()),
    };
    let (id, put) = (made["id"].as_str().unwrap_or("").to_string(), made["putUrl"].as_str().unwrap_or("").to_string());
    if !storage_ok(&put) {
        return Err("unexpected storage link".into());
    }
    let handle = tokio::fs::File::open(file).await.map_err(|_| "could not open the file".to_string())?;
    let up = client.put(&put).header("content-length", size).body(reqwest::Body::from(handle)).send().await;
    if !matches!(&up, Ok(r) if r.status().is_success()) {
        return Err("the upload failed".into());
    }
    match signed_post(client, base, key, device_id, "/api/transfer/complete", serde_json::json!({ "id": id }).to_string()).await {
        Ok(r) if r.status().is_success() => Ok(()),
        _ => Err("the relay did not confirm it".into()),
    }
}

#[tauri::command]
async fn pick_clips_folder(app: AppHandle, sh: Sh<'_>) -> Result<String, String> {
    let picked = tauri::async_runtime::spawn_blocking({
        let app = app.clone();
        move || app.dialog().file().blocking_pick_folder()
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(folder) = picked.and_then(|p| p.into_path().ok()) else { return Err("cancelled".into()) };
    let mut s = load_settings(&app);
    s.clips_root = folder.to_string_lossy().into_owned();
    let path = settings_path(&app).ok_or("No settings folder")?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(&path, serde_json::to_string_pretty(&s).unwrap()).map_err(|e| e.to_string())?;
    log(&sh, "info", &format!("Clips folder set to {}.", s.clips_root));
    Ok(s.clips_root)
}

/// Lets the owner pick files on this laptop and sends copies to the Mac. They land under from-laptop/ in its clips folder.
#[tauri::command]
async fn send_to_mac(app: AppHandle, sh: Sh<'_>) -> Result<String, String> {
    let settings = load_settings(&app);
    let key = load_key().ok_or("This laptop is not paired yet.")?;
    if settings.device_id.is_empty() {
        return Err("This laptop is not paired yet.".into());
    }
    let picked = tauri::async_runtime::spawn_blocking({
        let app = app.clone();
        move || app.dialog().file().add_filter("Clips", &EXTS).blocking_pick_files()
    })
    .await
    .map_err(|e| e.to_string())?;
    let files: Vec<PathBuf> = picked.unwrap_or_default().into_iter().filter_map(|p| p.into_path().ok()).collect();
    if files.is_empty() {
        return Err("cancelled".into());
    }
    let base = settings.relay_url.trim_end_matches('/').to_string();
    let client = reqwest::Client::builder().timeout(Duration::from_secs(3600)).user_agent(format!("android-pilot-agent/{}", env!("CARGO_PKG_VERSION"))).build().map_err(|e| e.to_string())?;
    let (mut sent, mut failed) = (0, 0);
    for file in files {
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let rel = format!("from-laptop/{name}");
        let size = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        if clean_path(&rel).is_none() || size == 0 || size > MAX_FILE {
            log(&sh, "warn", &format!("Not sent: {name} (name or size not allowed)."));
            failed += 1;
            continue;
        }
        log(&sh, "info", &format!("Sending {name} to the Mac…"));
        match upload_file(&client, &base, &key, &settings.device_id, &file, &rel, size, &["mac"]).await {
            Ok(()) => { sent += 1; log(&sh, "info", &format!("Sent {name}.")) }
            Err(why) => { failed += 1; log(&sh, "warn", &format!("Not sent: {name} ({why}).")) }
        }
    }
    Ok(format!("{sent} sent{}", if failed > 0 { format!(", {failed} failed") } else { String::new() }))
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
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
        .invoke_handler(tauri::generate_handler![get_status, get_logs, clear_logs, pair_device, forget_connection, list_phones, set_remote_posting, adb_keyboard_installed, install_adb_keyboard, set_remote, adb_status, install_platform_tools, pick_clips_folder, send_to_mac, check_update, install_update])
        .run(tauri::generate_context!())
        .expect("error while running the agent");
}

#[cfg(test)]
mod tests {
    /// Live check: the file at the pinned URL still has the pinned SHA-256 (otherwise the button would refuse to install).
    #[tokio::test]
    #[ignore]
    async fn pinned_adb_keyboard_download_matches() {
        let bytes = reqwest::get(KEYBOARD_URL).await.unwrap().bytes().await.unwrap();
        let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, KEYBOARD_SHA256);
        assert!(bytes.len() < 200_000);
    }

    /// Live check against Google's real server: manifest, size, SHA-1, unzip, and that the unpacked adb runs.
    #[tokio::test]
    #[ignore]
    async fn real_platform_tools_download_verifies_and_unpacks() {
        let xml = reqwest::get(format!("{TOOLS_BASE}repository2-3.xml")).await.unwrap().text().await.unwrap();
        let os = if cfg!(windows) { "windows" } else { "macosx" };
        let (file, sha1_hex, size, _) = pick_archive(&xml, os).unwrap();
        let bytes = reqwest::get(format!("{TOOLS_BASE}{file}")).await.unwrap().bytes().await.unwrap();
        assert_eq!(bytes.len() as u64, size);
        let digest: String = sha1::Digest::finalize(<sha1::Sha1 as sha1::Digest>::new_with_prefix(&bytes)).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, sha1_hex);
        let dir = std::env::temp_dir().join(format!("pt-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let zip = dir.join("p.zip");
        std::fs::write(&zip, &bytes).unwrap();
        extract_zip(&zip, &dir.join("out")).unwrap();
        let adb = dir.join("out/platform-tools").join(if cfg!(windows) { "adb.exe" } else { "adb" });
        let o = std::process::Command::new(&adb).arg("version").output().unwrap();
        println!("{}", String::from_utf8_lossy(&o.stdout));
        assert!(o.status.success());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn picks_stable_platform_tools() {
        let xml = r#"<remotePackage path="platform-tools"><revision><major>37</major><minor>0</minor><micro>4</micro></revision><channelRef ref="channel-2"/><archives>
<archive><complete><size>1</size><checksum type="sha1">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</checksum><url>platform-tools_r37.0.4-win.zip</url></complete><host-os>windows</host-os></archive></archives></remotePackage>
<remotePackage path="platform-tools"><revision><major>37</major><minor>0</minor><micro>3</micro></revision><channelRef ref="channel-0"/><archives>
<archive><complete><size>16</size><checksum type="sha1">d3a7b6bec229a1f6d4a820ca5b22eefbafdeb08f</checksum><url>platform-tools_r37.0.3-darwin.zip</url></complete><host-os>macosx</host-os></archive>
<archive><complete><size>8</size><checksum type="sha1">1f41bf0a29e264e62226a9800c7e5b7c0f2b39e8</checksum><url>platform-tools_r37.0.3-win.zip</url></complete><host-os>windows</host-os></archive></archives></remotePackage>"#;
        let (url, sha, size, ver) = pick_archive(xml, "windows").unwrap();
        assert_eq!((url.as_str(), size, ver.as_str()), ("platform-tools_r37.0.3-win.zip", 8, "37.0.3"));
        assert_eq!(sha.len(), 40);
        assert!(pick_archive(xml, "macosx").unwrap().0.ends_with("darwin.zip"));
        assert!(pick_archive(xml, "linux").is_none());
    }

    #[test]
    fn refuses_odd_archive_names() {
        let xml = r#"<remotePackage path="platform-tools"><revision><major>1</major></revision><channelRef ref="channel-0"/><archives>
<archive><complete><size>1</size><checksum type="sha1">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</checksum><url>../evil.zip</url></complete><host-os>windows</host-os></archive></archives></remotePackage>"#;
        assert!(pick_archive(xml, "windows").is_none());
    }

    use super::*;

    #[test]
    fn paths_follow_the_same_rules_as_the_relay() {
        for good in ["done/2026-12-28/style1/clip (1).mp4", "inbox/ambient/n3on/a.MOV", "from-laptop/ünï.mp4", "x.txt"] {
            assert!(clean_path(good).is_some(), "{good}");
        }
        for bad in ["../x.mp4", "/abs/x.mp4", "a/../b.mp4", "a\\b.mp4", "inbox/.hid.mp4", "clip.exe", "a/b/c/d/e/f/g.mp4", "", "con.mp4", "a/nul.mp4", "a /x.mp4", "x.mp4 ", "a:b.mp4", "a/b*.mp4", "a\0b.mp4"] {
            assert!(clean_path(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn only_the_relays_storage_host_is_allowed() {
        assert!(storage_ok("https://29aea547cbe39d231b9b8482bcd14e5b.r2.cloudflarestorage.com/bucket/t/abc?X=1"));
        for bad in ["http://29aea547cbe39d231b9b8482bcd14e5b.r2.cloudflarestorage.com/x", "https://evil.com/x", "https://29aea547cbe39d231b9b8482bcd14e5b.r2.cloudflarestorage.com.evil.com/x", "https://zzzz.r2.cloudflarestorage.com/x", "file:///etc/passwd"] {
            assert!(!storage_ok(bad), "{bad}");
        }
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("ap-test-{}", now()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.mp4");
        assert_eq!(free_name(a.clone()), a);
        std::fs::write(&a, b"x").unwrap();
        assert_eq!(free_name(a.clone()), dir.join("a (2).mp4"));
        std::fs::write(dir.join("a (2).mp4"), b"x").unwrap();
        assert_eq!(free_name(a), dir.join("a (3).mp4"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Full laptop round trip against a local relay: needs RELAY, CODE (pairing code), ID_FILE (where the device id is written),
    /// ROOT (clips folder) and a sender that sends to that id while this waits. Run by the shell script in the test notes.
    #[tokio::test]
    #[ignore]
    async fn laptop_receives_and_sends() {
        let relay = std::env::var("RELAY").unwrap();
        let code: String = std::env::var("CODE").unwrap().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let root = PathBuf::from(std::env::var("ROOT").unwrap());
        let key = SigningKey::generate(&mut OsRng);
        let c = reqwest::Client::new();
        let r = c.post(format!("{relay}/api/agent/pair")).json(&serde_json::json!({"code": code, "publicKey": B64.encode(key.verifying_key().to_bytes()), "name": "Rust laptop"})).send().await.unwrap();
        let id = r.json::<serde_json::Value>().await.unwrap()["deviceId"].as_str().unwrap().to_string();
        std::fs::write(std::env::var("ID_FILE").unwrap(), &id).unwrap();
        let sh = Shared { bridge: Mutex::new(Bridge::default()), logs: Mutex::new(VecDeque::new()), log_file: Mutex::new(None), wake: tokio::sync::Notify::new() };
        let settings = Settings { relay_url: relay.clone(), name: "t".into(), device_id: id.clone(), clips_root: root.to_string_lossy().into_owned(), remote_off: false, remote_posting: false };
        let want = root.join("done/2026-12-28/style1/rust test.mp4");
        for _ in 0..60 {
            sync_transfers(&c, root.clone(), &sh, &settings, &key).await;
            if want.exists() { break; }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        assert!(want.exists(), "the clip should have arrived in the same folder layout");
        assert_eq!(std::fs::read(&want).unwrap().len(), 1_500_000, "all bytes arrived");
        assert!(!std::fs::read_dir(want.parent().unwrap()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".part")), "no .part leftovers");
        for l in sh.logs.lock().unwrap().iter() { println!("log: {}", l.msg); }
        // and back to the Mac
        let up = root.join("note.txt");
        std::fs::write(&up, b"from the rust laptop").unwrap();
        upload_file(&c, &relay, &key, &id, &up, "from-laptop/note.txt", 20, &["mac"]).await.unwrap();
        println!("uploaded to the Mac");
    }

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

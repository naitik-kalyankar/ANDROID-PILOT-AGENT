# Android Pilot Agent

A small Mac and Windows app for a laptop that has phones plugged in. It keeps **one outbound connection** to your dashboard's relay and shows:
whether the bridge is connected, the phones it can see, a log, the app version and update checks.

## Security model
- **Nothing listens.** The app only calls out (HTTPS). No open ports, no remote shell, no file access from the relay.
- **Per-laptop identity.** Pairing makes an Ed25519 key pair on the laptop. Only the public key leaves it. The private key is kept in the
  system keychain (macOS Keychain / Windows Credential Manager), never in a file or in the logs.
- **One-time pairing code** from the dashboard ("Laptops" → "Add a laptop"): 50 bits, valid 10 minutes, single use, stored hashed, rate limited.
- **Signed requests.** Every call is signed over method, path, time, a one-time nonce and the body hash. The relay accepts it for 60 seconds
  only once, so a captured request can't be replayed or changed. Stealing the relay's storage gives no way to impersonate a laptop.
- **Revocable.** Remove a laptop on the dashboard and it is distrusted at once.
- **Signed updates.** Updates are checked against a minisign public key built into the app; an unsigned or altered update is refused.
- The window may only call the app's own commands (strict CSP, minimal capabilities).

## Releasing
1. Generate a key once: `npx tauri signer generate -w ~/.config/android-pilot/agent-updater.key`. Put its **public** key in `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`).
2. Add repo secrets `TAURI_SIGNING_PRIVATE_KEY` (the key file's contents) and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (empty if none). Never commit the key.
3. Bump the version in `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml`, `package.json`; commit; `git tag v0.1.1 && git push --tags`.
   The workflow builds Mac (Apple silicon + Intel) and Windows, signs the update files and publishes the release with `latest.json`.
   Apps that are already installed offer the update under **About → Check for updates**.

The release repo must be public for the in-app updater to read `latest.json` without a token.

## Develop
`npm install`, then `npx tauri dev` (needs Rust). Live check of pairing against a relay:
`RELAY=http://127.0.0.1:3300 CODE=XXXXX-XXXXX cargo test relay -- --ignored --nocapture` (in `src-tauri`).

## Status
Built: window (status, phones, logs, settings, about), pairing and signed bridge heartbeat, signed updater.
Not built yet: receiving and running phone commands, clip transfer (R2), screenshots to the dashboard, the phone-control scripts on Windows.
Unsigned builds: the Mac app is ad-hoc signed and Windows is not code-signed, so the first launch shows an OS warning.

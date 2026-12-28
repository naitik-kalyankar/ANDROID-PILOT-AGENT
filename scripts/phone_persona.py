#!/usr/bin/env python3
"""Phone persona: what this automation needs to know about one phone, learned once and saved.

  phone_persona.py --scan [--serial S]     read-only: model, Android, screen, density, language, Android users
                                           (the App clone / dual-app user), Instagram per user, keyboard. Safe while posting.
  phone_persona.py --learn [--serial S]    also opens Instagram once per profile and records where the main buttons sit
                                           (as fractions of the screen, so another screen size can use them). Takes the phone
                                           lock, so it refuses to run while a post or an edit job is running.
  phone_persona.py --show [--serial S]     print the saved persona
  phone_persona.py --list                  every saved persona

Saved to  $POSTING_STATE_DIR (default ~/Movies/kick-batch/.posting)/personas/<serial>.json.
It never posts, never taps Archive/Delete/Share, and only reads the screen (uiautomator dump) after launching the app.
Nothing here is imported by the live posting scripts yet; they keep working exactly as before.
"""
import argparse
from portable import try_lock
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

STATE = Path(os.environ.get("POSTING_STATE_DIR", Path.home() / "Movies/kick-batch/.posting"))
PERSONAS = STATE / "personas"
LOCK = STATE / ".posting.lock"
PACKAGE = "com.instagram.android"
VERSION = 1

# Buttons to find by their accessibility label on the screen named. Fractions are saved, never pixels.
ANCHORS = {
    "home": {"home_tab": ["Home"], "search_tab": ["Search and explore", "Search"], "reels_tab": ["Reels"],
             "create_tab": ["Create", "New post"], "profile_tab": ["Profile"]},
    "profile": {"edit_profile": ["Edit profile"], "reels_grid_tab": ["Reels"], "posts_grid_tab": ["Posts", "Grid view"]},
}


def adb(serial, *args, timeout=40):
    r = subprocess.run(["adb", "-s", serial, *args], capture_output=True, text=True, timeout=timeout)
    return r.stdout if r.returncode == 0 else ""


def sh(serial, cmd, timeout=40):
    return adb(serial, "shell", cmd, timeout=timeout).strip()


def pick_serial(wanted):
    out = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=20).stdout.splitlines()[1:]
    ready = [l.split()[0] for l in out if l.strip().endswith("device")]
    if wanted:
        if wanted not in ready:
            sys.exit(f"Phone {wanted} is not connected (connected: {', '.join(ready) or 'none'}).")
        return wanted
    if len(ready) != 1:
        sys.exit(f"Connected phones: {', '.join(ready) or 'none'}. Choose one with --serial.")
    return ready[0]


def last_line(text):
    lines = text.splitlines()
    return lines[-1] if lines else ""


def scan(serial):
    prop = lambda k: sh(serial, f"getprop {k}")
    size = re.search(r"(\d+)x(\d+)", last_line(sh(serial, "wm size")))
    dens = re.search(r"(\d+)", last_line(sh(serial, "wm density")))
    w, h = (int(size.group(1)), int(size.group(2))) if size else (0, 0)
    users = []
    for m in re.finditer(r"UserInfo\{(\d+):([^:}]*):", sh(serial, "pm list users")):
        uid, name = int(m.group(1)), m.group(2)
        has = f"package:{PACKAGE}" in sh(serial, f"pm list packages --user {uid} {PACKAGE}")
        launcher = ""
        if has:
            out = sh(serial, f"cmd package resolve-activity --user {uid} --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER {PACKAGE}")
            line = last_line(out).strip()
            launcher = line if "/" in line else ""
        users.append({"user": uid, "name": name, "instagram": has, "launcher": launcher})
    insta = sorted((u for u in users if u["instagram"]), key=lambda u: u["user"])
    profiles = {str(i + 1): {"user": u["user"], "androidUserName": u["name"], "launcher": u["launcher"],
                             "kind": "original" if u["user"] == 0 else "clone"} for i, u in enumerate(insta)}
    return {
        "version": VERSION, "serial": serial, "scannedAt": int(time.time()),
        "device": {"brand": prop("ro.product.brand"), "model": prop("ro.product.model"), "android": prop("ro.build.version.release"),
                   "sdk": int(prop("ro.build.version.sdk") or 0), "locale": prop("persist.sys.locale") or prop("ro.product.locale")},
        "screen": {"width": w, "height": h, "density": int(dens.group(1)) if dens else 0},
        "profiles": profiles,
        "keyboard": {"adbKeyboard": "com.android.adbkeyboard" in sh(serial, "pm list packages com.android.adbkeyboard")},
    }


def load(serial):
    p = PERSONAS / f"{serial}.json"
    return json.loads(p.read_text()) if p.is_file() else None


def save(persona):
    PERSONAS.mkdir(parents=True, exist_ok=True)
    p = PERSONAS / f"{persona['serial']}.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(persona, indent=2, ensure_ascii=False))
    tmp.chmod(0o600)
    tmp.replace(p)
    return p


def dump_ui(serial):
    """Elements on screen, or [] when nothing can be read (a playing video blocks uiautomator)."""
    sh(serial, "uiautomator dump /sdcard/persona_ui.xml", timeout=30)
    xml = adb(serial, "exec-out", "cat", "/sdcard/persona_ui.xml")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    out = []
    for n in root.iter("node"):
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
        if b:
            out.append({"text": n.get("text", ""), "desc": n.get("content-desc", ""), "rid": n.get("resource-id", ""),
                        "box": tuple(int(v) for v in b.groups())})
    return out


def record(elements, names, w, h):
    found = {}
    for key, labels in names.items():
        for e in elements:
            label = (e["desc"] or e["text"]).strip()
            if any(label == l or label.startswith(l) for l in labels):
                x0, y0, x1, y1 = e["box"]
                found[key] = {"label": label, "cx": round((x0 + x1) / 2 / w, 4), "cy": round((y0 + y1) / 2 / h, 4),
                              "w": round((x1 - x0) / w, 4), "h": round((y1 - y0) / h, 4)}
                break
    return found


def take_lock():
    STATE.mkdir(parents=True, exist_ok=True)
    fh = open(LOCK, "a+")
    if not try_lock(fh):
        sys.exit("A post or an edit job is using the phone right now. Nothing was touched; try again when it has finished.")
    return fh


def learn(serial, persona):
    lock = take_lock()  # held until the process exits
    w, h = persona["screen"]["width"], persona["screen"]["height"]
    if not w or not h:
        sys.exit("Could not read the screen size; is the phone awake and connected?")
    for pid, prof in persona["profiles"].items():
        print(f"Profile {pid} ({prof['kind']}, Android user {prof['user']}): opening Instagram…")
        sh(serial, f"am force-stop --user {prof['user']} {PACKAGE}")
        time.sleep(1.5)
        sh(serial, f"am start --user {prof['user']} -n {prof['launcher']}" if prof["launcher"] else f"monkey --user {prof['user']} -p {PACKAGE} 1")
        time.sleep(7)
        els = dump_ui(serial)
        if not els:
            print("  The screen could not be read (a video may be playing). Skipped; run --learn again on a quiet screen.")
            continue
        home = record(els, ANCHORS["home"], w, h)
        prof["anchors"] = {"home": home}
        print(f"  Home screen: found {', '.join(home) or 'nothing'}")
        if "profile_tab" in home:
            sh(serial, "input tap {} {}".format(*scale_point(persona, home["profile_tab"]["cx"], home["profile_tab"]["cy"])))
            time.sleep(3.5)
            pe = dump_ui(serial)
            prof["anchors"]["profile"] = record(pe, ANCHORS["profile"], w, h)
            acct = next((e["text"] for e in pe if e["rid"].endswith("action_bar_title") and e["text"]), "")
            if acct:
                prof["account"] = acct
            print(f"  Profile screen: found {', '.join(prof['anchors']['profile']) or 'nothing'}" + (f" · account {acct}" if acct else ""))
        sh(serial, "input keyevent KEYCODE_HOME")
    persona["learnedAt"] = int(time.time())
    persona["anchorsLearned"] = bool(persona["profiles"]) and all(p.get("anchors", {}).get("home") for p in persona["profiles"].values())
    lock.close()


def scale_point(persona, cx, cy):
    """Pixel position on THIS phone for an anchor saved as fractions of the screen."""
    return int(cx * persona["screen"]["width"]), int(cy * persona["screen"]["height"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--scan", action="store_true")
    g.add_argument("--learn", action="store_true")
    g.add_argument("--show", action="store_true")
    g.add_argument("--list", action="store_true")
    ap.add_argument("--serial")
    ap.add_argument("--no-save", action="store_true", help="print the persona, do not write the file")
    a = ap.parse_args()
    if a.list:
        for p in sorted(PERSONAS.glob("*.json")):
            d = json.loads(p.read_text())
            print(f"{d['serial']}  {d['device']['brand']} {d['device']['model']}  {d['screen']['width']}x{d['screen']['height']}  profiles: {len(d['profiles'])}")
        return
    serial = pick_serial(a.serial)
    if a.show:
        print(json.dumps(load(serial) or {}, indent=2, ensure_ascii=False))
        return
    persona = scan(serial)
    old = load(serial)
    if old:  # keep what was learned before when only re-scanning
        for pid, prof in persona["profiles"].items():
            before = old.get("profiles", {}).get(pid, {})
            for k in ("anchors", "account"):
                if before.get(k):
                    prof[k] = before[k]
        for k in ("learnedAt", "anchorsLearned"):
            if k in old:
                persona[k] = old[k]
    if a.learn:
        learn(serial, persona)
    if a.no_save:
        print(json.dumps(persona, indent=2, ensure_ascii=False))
    else:
        print(f"Saved {save(persona)}")
        d = persona["device"]
        print(f"{d['brand']} {d['model']} · Android {d['android']} · {persona['screen']['width']}x{persona['screen']['height']} @ {persona['screen']['density']}dpi · {len(persona['profiles'])} Instagram profile(s)")


if __name__ == "__main__":
    main()

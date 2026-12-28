#!/usr/bin/env python3
"""Post a video from this Mac as an Instagram Reel using a USB-connected phone.

  ./post_reel.py clip.mp4 --caption "My caption #tag"          # stop before Share
  ./post_reel.py clip.mp4 --caption "My caption #tag" --share  # publish

Without --caption, the text in clip.txt (next to clip.mp4) is used if present.
"""

import argparse
import base64
import contextlib
import os
import re
import shlex
import tempfile
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PACKAGE = "com.instagram.android"
REEL_ACTIVITY = f"{PACKAGE}/com.instagram.share.handleractivity.ReelShareHandlerActivity"
# Profile 1 = the original Instagram app; profile 2 = the phone's App clone (Android user 999, labelled "Ⅱ·Instagram").
PROFILES = {1: {"label": "Instagram", "user": 0}, 2: {"label": "\u2161·Instagram", "user": 999}}
PROFILE = 1
SHARE_TAPPED = False  # once Share is tapped, a failure is no longer "safe to retry"
PUSHED = None  # name of the temporary copy this run put on the phone (only this one is ever removed here)
REMOTE_DIR = "/sdcard/Movies"
UI_DUMP = "/sdcard/post_reel_ui.xml"
ADB_IME = "com.android.adbkeyboard/.AdbIME"  # lets the Mac type any language, see type_caption


def adb(*args):
    result = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        sys.exit(f"adb {args[0]} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def screen():
    """Return the elements on screen, or [] if the screen can't be read yet."""
    out = adb("shell", f"rm -f {UI_DUMP}; uiautomator dump {UI_DUMP} >/dev/null 2>&1; cat {UI_DUMP} 2>/dev/null; true")
    try:
        return [node.attrib for node in ET.fromstring(out).iter("node")]
    except ET.ParseError:
        return []


def find(nodes, resource_id=None, text=None):
    for node in nodes:
        if resource_id and node["resource-id"].endswith("/" + resource_id):
            return node
        if text and text in (node["text"], node["content-desc"]):
            return node
    return None


def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node["bounds"]))
    adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))


def black_already_on():
    state = Path(os.environ.get("POSTING_STATE_DIR", Path.home() / "Movies/kick-batch/.posting"))
    try:
        pid = int((state / "black.pid").read_text())
        return "scrcpy" in subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True).stdout
    except (OSError, ValueError):
        return False


@contextlib.contextmanager
def black_display():
    """Wake the phone and keep its display off with scrcpy, only for the length of the block."""
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    if black_already_on():  # the dashboard is already holding the display off; a second scrcpy quitting would turn it back on
        yield
        return
    try:
        scrcpy = subprocess.Popen(["scrcpy", "--turn-screen-off", "--no-window", "--no-video", "--no-audio"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        scrcpy = None  # Posting works without it; the display just stays lit.
    try:
        yield
    finally:
        if scrcpy:
            scrcpy.terminate()
            scrcpy.wait(timeout=15)


def wait_for_upload():
    """Done when the "Sharing to…" banner is gone. While a video plays (the feed or the new reel) the phone can't
    list its screen at all, so two empty reads in a row after the first 15 s also mean Instagram is already showing it."""
    started, empty = time.time(), 0
    for _ in range(36):
        time.sleep(5)
        nodes = screen()
        empty = 0 if nodes else empty + 1
        if nodes and not any(n["text"].startswith("Sharing to") for n in nodes):
            return print("Upload finished. Check your profile.") or True
        if empty >= 2 and time.time() - started > 15:
            return print("Upload finished (Instagram is playing the reel). Check your profile.") or True
    print("Could not confirm the upload finished. Check your profile.")
    return False


def push_video(video):
    name = f"reel_{int(time.time())}{video.suffix.lower()}"
    remote = f"{REMOTE_DIR}/{name}"
    adb("push", str(video), remote)
    global PUSHED
    PUSHED = name
    adb("shell", "am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", f"file://{remote}")

    for _ in range(20):
        user = PROFILES[PROFILE]["user"]  # each Android user (the App clone is one) has its own media ids
        rows = adb("shell", f"content query --user {user} --uri content://media/external/video/media --projection _id:_display_name")
        match = re.search(rf"_id=(\d+), _display_name={re.escape(name)}$", rows, re.MULTILINE)
        if match:
            return f"content://media/external/video/media/{match.group(1)}"
        time.sleep(1)
    sys.exit("The phone did not index the copied video.")


def remove_pushed_copy():
    """Delete the temporary copy this run pushed (never anything else). Best effort: a failure here never fails a post."""
    if not PUSHED or os.environ.get("KEEP_PHONE_COPY") == "1":
        return
    try:
        import phone_clean
        if phone_clean.delete([PUSHED]):
            print("Removed the temporary video copy from the phone.")
    except Exception as e:  # noqa: BLE001
        print(f"Could not remove the temporary copy ({type(e).__name__}); it will be cleaned up later.")


def send_to_instagram(uri):
    adb("shell", "am", "start", "--user", str(PROFILES[PROFILE]["user"]), "-a", "android.intent.action.SEND", "-t", "video/mp4",
        "--eu", "android.intent.extra.STREAM", uri, "--grant-read-uri-permission", "-n", REEL_ACTIVITY)


def launcher_activity(user):
    """The app's own launcher screen for that Android user (the clone has to be started explicitly)."""
    out = adb("shell", "cmd", "package", "resolve-activity", "--user", str(user), "--brief",
              "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", PACKAGE).strip().splitlines()
    return out[-1].strip() if out and "/" in out[-1] else f"{PACKAGE}/com.instagram.mainactivity.LauncherActivity"


def open_caption_screen(uri):
    user = PROFILES[PROFILE]["user"]
    adb("shell", "am", "force-stop", "--user", str(user), PACKAGE)
    # A cold start drops the shared video, so let Instagram finish loading first.
    adb("shell", "am", "start", "--user", str(user), "-n", launcher_activity(user))
    time.sleep(8)
    send_to_instagram(uri)

    deadline = time.time() + 150
    resent, last_progress = 0, time.time()
    while time.time() < deadline:
        time.sleep(3)
        nodes = screen()
        if find(nodes, resource_id="caption_input_text_view"):
            return
        # The phone has an App clone with a second Instagram, so Android asks which one to use.
        # The chosen profile is picked by its exact label ("Instagram" = original, "II·Instagram" = clone).
        if any(n["text"] == "Complete action using" for n in nodes):
            original = [n for n in nodes if n["text"] == PROFILES[PROFILE]["label"]]
            if original:
                tap(original[0])
                last_progress = time.time()
            continue
        next_button = find(nodes, text="Next")
        if next_button:
            tap(next_button)
            last_progress = time.time()
        elif time.time() - last_progress > 25 and resent < 3:
            send_to_instagram(uri)  # the share can get dropped while Instagram is still starting
            resent += 1
            last_progress = time.time()
    sys.exit("Could not reach the caption screen. Check the phone for a popup, then run again.")


def plain_ascii(text):
    return all(c == "\n" or " " <= c <= "~" for c in text)


def unicode_ready():
    return "com.android.adbkeyboard" in adb("shell", "ime", "list", "-s")


def keyboard_shown():
    return "mInputShown=true" in adb("shell", "dumpsys input_method | grep mInputShown")


def type_line(line, unicode):
    if unicode:  # base64 keeps every character (Japanese, emoji, accents) intact through the shell
        adb("shell", "am", "broadcast", "-a", "ADB_INPUT_B64", "--es", "msg", base64.b64encode(line.encode()).decode())
    else:
        adb("shell", "input text " + shlex.quote(line.replace(" ", "%s")))


def type_caption(caption):
    unicode = not plain_ascii(caption)
    for _ in range(10):
        field = find(screen(), resource_id="caption_input_text_view")
        if field:
            break
        time.sleep(2)
    else:
        sys.exit("Caption box not found. Nothing was posted.")
    for _ in range(4):  # the App clone is slower to open its keyboard; make sure the box has focus first
        tap(field)
        time.sleep(2)
        if keyboard_shown():
            break
        field = find(screen(), resource_id="caption_input_text_view") or field
    previous = adb("shell", "settings", "get", "secure", "default_input_method").strip()
    try:
        if unicode:  # use the helper keyboard only while typing, then give the phone its own keyboard back
            adb("shell", "ime", "set", ADB_IME)
            time.sleep(1.5)
        for number, line in enumerate(caption.split("\n")):
            if number:
                adb("shell", "input", "keyevent", "KEYCODE_ENTER")
            if line:
                type_line(line, unicode)
    finally:
        if unicode and previous and previous != "null":
            adb("shell", "ime", "set", previous)
    time.sleep(1.5)

    # Leave caption editing: tap the OK / Done button if shown, otherwise close the keyboard (only if one is open).
    nodes = screen()
    done = find(nodes, text="OK") or find(nodes, text="Done")
    if done:
        tap(done)
    elif keyboard_shown():
        adb("shell", "input", "keyevent", "KEYCODE_BACK")
    time.sleep(2)
    if keyboard_shown():  # a tap near the bottom would press a key instead of Share
        adb("shell", "input", "keyevent", "KEYCODE_BACK")
        time.sleep(2)
        if keyboard_shown():
            sys.exit("The keyboard is still open on the phone. Nothing was posted.")

    field = find(screen(), resource_id="caption_input_text_view")
    # the keyboard may capitalise the first letter on its own; anything else that differs is a real mismatch
    same = lambda a, b: " ".join(a.split())[:1].lower() + " ".join(a.split())[1:] == " ".join(b.split())[:1].lower() + " ".join(b.split())[1:]
    if not field or not same(field["text"], caption):
        seen = field["text"] if field else "(caption box not on screen: another screen or popup is open)"
        sys.exit(f"The caption on the phone doesn't match. Nothing was posted; check the phone.\n  wanted: {caption!r}\n  found:  {seen!r}")


def wait_for(predicate, seconds=30, pause=2):
    """Poll the phone screen until predicate(nodes) returns something truthy."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        nodes = screen()
        found = predicate(nodes)
        if found:
            return found
        time.sleep(pause)
    return None


def set_cover(image, open_editor=None):
    """Instagram's own cover step: Edit cover > Add from camera roll > the newest photo > Done.
    Nothing here can publish; any surprise stops with 'Nothing was posted'."""
    if not image.is_file():
        sys.exit(f"Cover image not found: {image}. Nothing was posted.")
    with tempfile.TemporaryDirectory() as tmp:
        local = image
        if image.suffix.lower() in (".heic", ".heif", ".webp", ".png"):  # the phone's gallery picker wants a plain JPEG
            local = Path(tmp) / "cover.jpg"
            result = subprocess.run(["sips", "-s", "format", "jpeg", str(image), "--out", str(local)], capture_output=True, text=True)
            if result.returncode != 0 or not local.is_file():
                sys.exit("Could not convert the cover image to JPEG. Nothing was posted.")
        name = f"reelcover_{re.sub(r'[^a-z0-9]+', '_', image.stem.lower())}.jpg"
        remote = f"/sdcard/Pictures/{name}"
        adb("shell", "rm", "-f", remote)  # a fresh copy is always the newest photo in the picker
        adb("push", str(local), remote)
    adb("shell", "am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", f"file://{remote}")
    for _ in range(15):
        rows = adb("shell", "content query --uri content://media/external/images/media --projection _display_name")
        if f"_display_name={name}" in rows:
            break
        time.sleep(1)
    else:
        sys.exit("The phone did not index the cover image. Nothing was posted.")

    if open_editor:  # editing an already posted reel: its cover button is labelled differently
        open_editor()
    else:
        edit = find(screen(), text="Edit cover")
        if not edit:
            sys.exit("Edit cover button not found. Nothing was posted.")
        tap(edit)
    gallery = wait_for(lambda n: find(n, resource_id="add_from_gallery"))
    if not gallery:
        sys.exit("The cover screen did not open. Nothing was posted.")
    tap(gallery)
    photo = wait_for(lambda n: next((x for x in n if x["resource-id"].endswith("/gallery_image")), None))
    if not photo:
        sys.exit("The photo picker did not open. Nothing was posted.")
    tap(photo)
    done = wait_for(lambda n: find(n, text="Done") if find(n, resource_id="add_from_gallery") else None)
    if not done:
        sys.exit("The cover could not be confirmed. Nothing was posted.")
    tap(done)
    if not wait_for(lambda n: find(n, resource_id="caption_input_text_view"), seconds=20):
        sys.exit("Did not get back to the caption screen after setting the cover. Nothing was posted.")


def main():
    parser = argparse.ArgumentParser(description="Post a video as an Instagram Reel.")
    parser.add_argument("video", type=Path)
    parser.add_argument("--caption")
    parser.add_argument("--cover", type=Path, help="cover image (JPEG, PNG or HEIC) to set with Instagram's Edit cover")
    parser.add_argument("--profile", type=int, choices=sorted(PROFILES), default=1, help="1 = original Instagram app, 2 = the App clone")
    parser.add_argument("--share", action="store_true", help="publish (default: stop before Share)")
    args = parser.parse_args()
    global PROFILE
    PROFILE = args.profile

    if not args.video.is_file():
        sys.exit(f"No such file: {args.video}")
    caption = args.caption
    if caption is None:
        sidecar = args.video.with_suffix(".txt")
        caption = sidecar.read_text() if sidecar.is_file() else ""
    caption = caption.strip()
    if not plain_ascii(caption) and not unicode_ready():
        sys.exit("This caption has non-English characters or emoji, which needs the ADB Keyboard app on the phone. Nothing was posted.")

    adb("get-state")
    with black_display() if args.share else contextlib.nullcontext():
        print("Copying the video to the phone...")
        uri = push_video(args.video)
        print("Opening Instagram...")
        open_caption_screen(uri)
        if args.cover:
            print("Setting the cover...")
            set_cover(args.cover)
        if caption:
            print("Typing the caption...")
            type_caption(caption)

        if not args.share:
            print("Ready on the phone. Nothing posted. Review it and tap Share yourself, or rerun with --share.")
            return
        button = find(screen(), resource_id="share_button")
        if not button:
            sys.exit("Share button not found. Nothing was posted.")
        global SHARE_TAPPED
        SHARE_TAPPED = True
        tap(button)
        time.sleep(4)
        # First-time "About Reels" sheet (public sharing notice) appears with its own Share button.
        sheet = find(screen(), resource_id="clips_nux_sheet_share_button")
        if sheet:
            tap(sheet)
        time.sleep(3)
        if find(screen(), resource_id="share_button"):
            sys.exit("Still on the share screen. Check the phone before retrying, to avoid a double post.")
        print("Share tapped. Waiting for the upload...")
        if wait_for_upload():
            remove_pushed_copy()  # the reel is up: its temporary copy on the phone is no longer needed


if __name__ == "__main__":
    try:
        main()
    except SystemExit as stop:
        if stop.code in (None, 0):
            raise
        print(stop.code, file=sys.stderr)
        if not SHARE_TAPPED:
            remove_pushed_copy()  # nothing was posted, so the copy is useless; a retry pushes a fresh one
        sys.exit(1 if SHARE_TAPPED else 3)  # 3 = failed before Share: nothing was posted, safe to retry

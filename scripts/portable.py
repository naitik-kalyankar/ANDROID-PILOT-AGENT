"""Small helpers so the posting scripts run on macOS, Linux and Windows (the agent app runs them on other laptops)."""
import os

if os.name == "nt":
    import msvcrt

    def try_lock(fh):
        """Take an exclusive lock on the open file without waiting. True if we got it."""
        try:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def unlock(fh):
        try:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
else:
    import fcntl

    def try_lock(fh):
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    def unlock(fh):
        try:
            fcntl.flock(fh, fcntl.LOCK_UN)
        except OSError:
            pass


def phone_choice(state_dir, serial, profile=None):
    """None when this phone (and profile) may be used for posting and editing, else a short reason. Missing settings mean "on".
    Settings live in <state dir>/phone-prefs.json: {"phones": {"<serial>": {"on": bool, "profiles": {"1": bool, "2": bool}}}}."""
    import json
    try:
        with open(os.path.join(str(state_dir), "phone-prefs.json"), encoding="utf-8") as fh:
            mine = (json.load(fh).get("phones") or {}).get(serial) or {}
    except (OSError, ValueError):
        return None
    if mine.get("on") is False:
        return "this phone is switched off for posting and editing"
    if profile is not None and (mine.get("profiles") or {}).get(str(profile)) is False:
        return f"Profile {profile} is switched off on this phone"
    return None

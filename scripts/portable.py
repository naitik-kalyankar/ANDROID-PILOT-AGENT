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

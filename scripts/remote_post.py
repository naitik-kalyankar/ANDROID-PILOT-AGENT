#!/usr/bin/env python3
"""Post one reel from the agent app: takes the phone lock (so it never overlaps another post or edit job), then runs post_reel.py
exactly as the main Mac does, for the phone chosen with ANDROID_SERIAL. Without --share it stops before Share (a dry run).

  remote_post.py VIDEO --caption TEXT --profile 1|2 [--share]

Exit codes are post_reel.py's: 0 done, 3 failed before Share (nothing was posted), 1 failed after Share (check the profile).
"""
import os
import subprocess
import sys
from pathlib import Path

from portable import try_lock

STATE = Path(os.environ.get("POSTING_STATE_DIR", Path.home() / "Movies/kick-batch/.posting"))
POSTER = Path(os.environ.get("REMOTE_POST_REEL", Path(__file__).with_name("post_reel.py")))


def main():
    STATE.mkdir(parents=True, exist_ok=True)
    lock = open(STATE / ".posting.lock", "a+")
    if not try_lock(lock):
        print("The phone is busy with another post or job. Nothing was posted.", file=sys.stderr)
        return 3
    code = subprocess.run([sys.executable, str(POSTER), *sys.argv[1:]]).returncode
    lock.close()
    return code


if __name__ == "__main__":
    sys.exit(main())

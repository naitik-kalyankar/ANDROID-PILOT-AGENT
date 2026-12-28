#!/bin/bash
# Copies the automation scripts the agent runs from the main project (the agent repo is separate, so this is a manual step before a release).
set -e
cd "$(dirname "$0")"
for f in portable.py phone_persona.py post_reel.py remote_post.py; do cp "../automations/$f" "scripts/$f"; done
echo "scripts synced"

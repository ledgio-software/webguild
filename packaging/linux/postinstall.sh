#!/bin/sh
# After installing or upgrading the package.
if [ -f /var/lib/webguild-agent/state.json ]; then
    # Upgrade: restart with the new version (the service file points to the same path).
    systemctl restart webguild-agent 2>/dev/null || true
else
    echo "WebGuild Agent installed. Connect it with the code from your dashboard:"
    echo "  sudo webguild-agent enroll CODE --server https://your-webguild"
    echo "  sudo webguild-agent install-service"
fi

#!/bin/sh
# WebGuild Agent installer for Linux (x86_64 and ARM64, any systemd distribution).
#
#   curl -fsSL {{ server }}/install-agent.sh | sudo sh -s -- YOUR-CODE
#
# Downloads the agent from {{ server }}, checks its SHA-256, installs it to
# /usr/local/bin, connects it with your one-time code and starts it as a systemd service
# running as its own limited user. Read this script before running it: it is short.
set -eu

SERVER="{{ server }}"
CODE="${1:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root, e.g.: curl -fsSL $SERVER/install-agent.sh | sudo sh -s -- CODE" >&2
    exit 1
fi
case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *) echo "Sorry, $(uname -m) is not supported yet." >&2; exit 1 ;;
esac

NAME="webguild-agent-linux-$ARCH"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "Downloading the WebGuild Agent ($ARCH)..."
curl -fsSL "$SERVER/download/agent/$NAME" -o "$TMP/$NAME"
curl -fsSL "$SERVER/download/agent/$NAME.sha256" -o "$TMP/$NAME.sha256"
(cd "$TMP" && sha256sum -c "$NAME.sha256")
install -m 0755 "$TMP/$NAME" /usr/local/bin/webguild-agent

if [ -n "$CODE" ]; then
    /usr/local/bin/webguild-agent enroll "$CODE" --server "$SERVER"
fi
/usr/local/bin/webguild-agent install-service
echo "Done. Check it with: webguild-agent status"

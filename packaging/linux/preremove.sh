#!/bin/sh
# Before removing the package. Only on a real removal, not an upgrade:
# Debian passes "remove", RPM passes 0 (number of versions left).
case "${1:-}" in
    remove|purge|0) /usr/bin/webguild-agent uninstall || true ;;
esac

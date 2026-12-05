#!/bin/sh
# Database backups (runs in the "backup" service; see doc/Deploy.md).
#   sh backup.sh once     one backup now
#   sh backup.sh loop     one backup now, then every day at about 02:30 UTC
# Each backup is a compressed pg_dump in /backups (deploy/backups on the server), kept
# BACKUP_KEEP_DAYS days. Copy that folder off the server too: a backup on the same disk
# doesn't survive losing the server.
set -eu

KEEP="${BACKUP_KEEP_DAYS:-14}"

backup() {
    stamp=$(date -u +%Y-%m-%dT%H%M%SZ)
    tmp="/backups/.webguild-$stamp.dump.partial"
    pg_dump --format=custom --compress=9 --file="$tmp"
    mv "$tmp" "/backups/webguild-$stamp.dump"
    find /backups -name 'webguild-*.dump' -mtime +"$KEEP" -delete
    echo "backup: webguild-$stamp.dump ($(du -h "/backups/webguild-$stamp.dump" | cut -f1))"
}

case "${1:-once}" in
    once) backup ;;
    loop)
        backup
        while true; do
            now=$(date -u +%s)
            next=$(date -u -d "tomorrow 02:30" +%s 2>/dev/null || echo $((now + 86400)))
            sleep $((next - now))
            backup || echo "backup failed; trying again tomorrow" >&2
        done
        ;;
    *) echo "usage: backup.sh once|loop" >&2; exit 2 ;;
esac

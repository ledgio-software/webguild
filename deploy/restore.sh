#!/bin/sh
# Restore a backup into the running database. REPLACES everything in it.
#   sh deploy/restore.sh deploy/backups/webguild-2026-12-06T023000Z.dump
# Stops the web app and worker first, starts them again afterwards.
set -eu
file="${1:?usage: restore.sh BACKUP_FILE}"
[ -f "$file" ] || { echo "no such file: $file" >&2; exit 1; }
cd "$(dirname "$0")"
compose="docker compose -f docker-compose.yml"
printf 'This replaces the WebGuild database with %s. Type RESTORE to continue: ' "$file"
read -r answer
[ "$answer" = "RESTORE" ] || { echo "Cancelled."; exit 1; }
$compose stop web worker
$compose exec -T db pg_restore --username=webguild --dbname=webguild \
    --clean --if-exists --no-owner < "$file"
$compose up -d web worker
echo "Restored. Check the dashboard, then run: $compose logs -f web worker"

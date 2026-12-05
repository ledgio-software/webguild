# Deploying WebGuild

This runbook puts WebGuild on one Linux server with Docker. Six containers run there:

| Container | What it does |
|---|---|
| `db` | PostgreSQL 17. Its data lives in the `pgdata` volume. |
| `migrate` | Updates the database tables, then exits. It runs once each time you deploy. |
| `web` | The dashboard and the API that agents and heartbeats send to. |
| `worker` | Runs the uptime checks, scans, system checks and vulnerability lookups, and sends the alerts. |
| `caddy` | Serves HTTPS on ports 80 and 443. It gets the certificate and renews it itself, and offers post-quantum key exchange. |
| `backup` | Makes a `pg_dump` of the database every day into `deploy/backups`. |

Only Caddy can be reached from the internet. The database and the app ports are not published.

## 1. The server

- **Size:** 2 vCPU, 4 GB RAM and 40 GB disk is enough to start (see doc/Costs.md).
- **Software:** Ubuntu 24.04 with Docker Engine and the compose plugin (`docker compose version`).
- **DNS:** an A record (and AAAA for IPv6) for your app domain, for example `app.example.com`, pointing at the server.
- **Firewall:** open ports 22, 80 and 443 (TCP) and 443 (UDP). Close everything else.

```sh
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443 && sudo ufw enable
```

## 2. First deploy

```sh
git clone <your repo> webguild && cd webguild
cp deploy/.env.example deploy/.env
nano deploy/.env
```

Fill in `deploy/.env`:

- `WEBGUILD_DOMAIN`, `WEBGUILD_BASE_URL` and `ACME_EMAIL`.
- `POSTGRES_PASSWORD` and `WEBGUILD_SECRET_KEY`: make each one a long random value with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`.
- The SMTP settings, so that sign-up emails and alerts can be sent.
- Optional: Paystack, WhatsApp and the Web Risk key.

**Keep a copy of `WEBGUILD_SECRET_KEY` somewhere safe, outside the server, for example in a password manager.** Two-factor secrets, alert channel addresses and webhook secrets are encrypted with it (AES-256-GCM). If you lose the key, those values are lost, and a database backup can't bring them back.

Then start everything:

```sh
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml ps        # all "running"; migrate "exited (0)"
docker compose -f deploy/docker-compose.yml logs -f web worker
```

Open `https://<your domain>`, sign up and confirm your email. Then make your account the admin:

```sh
docker compose -f deploy/docker-compose.yml exec web webguild-cloud make-admin you@example.com
```

## 3. Check it works

- `https://<domain>/status`: shows "All systems working" about a minute after the worker starts.
- `https://<domain>/healthz`: returns `{"ok": true}`.
- Add your own site in the dashboard and run a scan. The **PQ-1** check should pass, because Caddy offers X25519MLKEM768.
- Send a test alert from **Alerts** and check that it arrives.
- Have an outside monitor (for example a free uptime service) watch `https://<domain>/status.json`. If it doesn't return `"ok": true`, you get told. This covers the case where WebGuild itself is down and can't alert anyone.

## 4. Updating

```sh
cd webguild && git pull
docker compose -f deploy/docker-compose.yml up -d --build
```

The update works like this:

1. `migrate` runs first. Only one copy can change the tables at a time.
2. `web` and `worker` restart on the new image after `migrate` succeeds.
3. Checks that were due during the restart run as soon as the worker is back.
4. Heartbeats are not marked late for the time WebGuild itself was down.

## 5. Backups

- The `backup` container writes `deploy/backups/webguild-<time>.dump` every day and deletes dumps older than `BACKUP_KEEP_DAYS` (14 by default).
- **Copy the backups off the server.** If the server dies, a backup on its own disk dies with it. For example, run a nightly `rclone copy deploy/backups remote:webguild-backups` from cron.
- Make a backup now: `docker compose -f deploy/docker-compose.yml run --rm --entrypoint sh backup /backup.sh once`.

### Restore

```sh
sh deploy/restore.sh deploy/backups/webguild-2026-12-06T023000Z.dump
```

The script asks you to type `RESTORE`. Then it stops the web app and the worker, replaces the database and starts both again. Use the same `WEBGUILD_SECRET_KEY` the backup was made with. Practise a restore once on a spare server before you need it for real.

## 6. Agent installers

The "Build agent" GitHub workflow builds the agent installers. Copy them into `deploy/downloads/`. The web container serves them from the **Systems** page. No restart is needed.

## 7. When something is wrong

| What you see | What to do |
|---|---|
| `/status` shows Monitoring "Down" | `docker compose -f deploy/docker-compose.yml logs --tail=100 worker` |
| `/status` shows Alerts "Delayed" | Messages are queued, not lost. Check the SMTP settings and the worker logs. |
| The site doesn't load or the certificate fails | `docker compose -f deploy/docker-compose.yml logs caddy`. Check that DNS points at this server and that ports 80 and 443 are open. |
| `migrate` exited with an error | Read `docker compose -f deploy/docker-compose.yml logs migrate`. Web and worker stay on the old version until it succeeds. |
| The disk is getting full | `docker system prune` (old images), and check the size of `deploy/backups`. |

## 8. Before the first customer

- [ ] A lawyer has reviewed the terms and privacy pages (`/terms`, `/privacy`).
- [ ] SMTP uses your own domain, with SPF, DKIM and DMARC set, so alerts don't land in spam.
- [ ] Paystack is in live mode, with the plan codes set in `deploy/.env`.
- [ ] Backups are copied off the server, and one restore has been tested.
- [ ] An outside monitor watches `/status.json`.
- [ ] `WEBGUILD_SECRET_KEY` is stored safely off the server.

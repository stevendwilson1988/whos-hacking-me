# Who's Hacking Me

Source for https://scratchbuild.net/whos-hacking-me/: a public, live table of visitors to the
server, with charts. It flags requests and failed SSH logins that look like hacking attempts.

## Layout

| Path | What it is |
|---|---|
| `app/app.py` | Flask app. Reads the nginx access log and `/var/log/auth.log`, stores rows in SQLite, and serves the page plus the `/api/visits`, `/api/facets` and chart APIs |
| `app/classify.py` | Rules that decide "Hacking Me: Yes/No" |
| `app/intel.py` | Attacker profiles: passive lookups (ASN, reverse DNS, RDAP, Shodan InternetDB, Tor exit list) run by a background thread and cached in the `ip_intel` table; served by `/api/ip/<ip>` |
| `app/connections.py` | Who's on, for the cables and drive bays on the site: one entry per visitor and per attacker over 24 hours, with minutes ago and which machine. Never an IP, location or page address. Served by `/api/connections`, which leaves out the visitor asking |
| `app/page.html`, `app/page.js` | The page and its live-updating table. The look comes from `/assets/lab.css` and the header from `/assets/strip.js`, both deployed by the home-site repo, so deploy that first |
| `app/test_connections.py` | Tests for that, and for the site's own background checks |
| `app/charts.js`, `app/chart.umd.js` | The bars, the chart over time and the 24 drive bays (Chart.js is vendored, see `chart.LICENSE.md`) |
| `app/test_charts.py` | Tests. They use a throwaway database but load `app.py` from `/opt/www-traffic` |
| `app/test_classify.py` | Tests for the rules in `classify.py`, using real paths from the log |
| `app/alerts.py` | Email alerts: database at 80% of its cap, old visits deleted, low disk, logging stalled. Sent from Gmail via a systemd credential |
| `app/forget.py` | Erases one IP address from the log, for someone who asks |
| `app/test_forget.py` | Tests for that and for the time limits |
| `app/test_alerts.py` | Tests for the storage limits and alerts (emails are captured, never sent) |
| `deploy/alerts.env.example` | Template for `/etc/www-traffic/alerts.env` (alert addresses, `WHT_MAX_DB_GB`, `WHT_MIN_FREE_GB`) |
| `app/test_intel.py` | Tests for profile parsing, the lookup queue and the `/api/ip` privacy gate (no network) |
| `deploy/www-traffic.service` | systemd unit (`/etc/systemd/system/`) |
| `deploy/nginx-limit.conf` | Rate limit zone (`/etc/nginx/conf.d/whos-hacking-me-limit.conf`) |
| `deploy/nginx-locations.conf` | Reference copy of the location blocks in `/etc/nginx/sites-available/default` |
| `deploy.sh` | Copies `app/` to the server and restarts the service |

## How it runs

- The live copy is in `/opt/www-traffic`, run by gunicorn on `127.0.0.1:5002` as the `www-traffic` service.
- It runs as its own `www-traffic` user (no login, no sudo), which can read the logs and only write to `/opt/www-traffic/data`.
- nginx proxies `/whos-hacking-me` to that port and limits each IP to 2 requests/s (burst 20).
- These files stay on the server and are not in git:
  - `data/traffic.db` (the live data)
  - `dbip-city-lite.mmdb` (the 127 MB GeoIP database from https://db-ip.com)
  - `dbip-asn-lite.mmdb` (the ASN database, from https://download.db-ip.com/free/dbip-asn-lite-YYYY-MM.mmdb.gz). Without it, profiles show the ASN as unknown
  - `/etc/www-traffic/alerts.env` and `/etc/www-traffic/smtp-password` (root-only; alert settings and the Gmail app password)

## What isn't counted as a visit

The site's pages ask for `/family-photos/?check`, `/snake/?check` and `/notices.txt` in the background, to show each machine's
status and the notice on the KVM. Nobody opened those, so `parse()` skips them (`OWN_CHECKS` in `app.py`).

## Storage and alerts

- The database is capped at `WHT_MAX_DB_GB` (5 GiB). Past it, the oldest visits are deleted down to 90%.
- If free disk drops below `WHT_MIN_FREE_GB` (5 GiB), the database is held at its current size: the oldest visits make room for new ones.
- The write-ahead log shrinks back to 64 MB after checkpoints.
- Each alert emails once when it starts and once when it clears. Changing the settings sends an "Alerts are set up" test email on restart.
- To change a setting: `sudo nano /etc/www-traffic/alerts.env && sudo systemctl restart www-traffic`.

## Whose IP is shown

Any website can make its visitors' browsers request an address like `/.env` here, so one such request proves nothing:

- nginx logs the browser's `Sec-Fetch-Site` header (the `scratchbuild` format in `deploy/nginx-log-format.conf`). A request another
  site caused is filed as "Cross-site request", never "Yes".
- An IP is shown only once it is in `listed_ips`: after an SSH login attempt, or `PUBLISH_AFTER` (3) different probed addresses.
  Until then its rows count in the charts, but the IP and location say "Hidden", and its other visits aren't relabelled.

## How long visitors are remembered

- 90 days after a visit (`WHT_KEEP_VISITOR_DAYS`), its IP address becomes a random stand-in and its city and user agent are erased.
  For IPs shown publicly it's a year (`WHT_KEEP_ATTACKER_DAYS`). The row stays, so the charts don't change.
- Removal requests go to the contact email in the page's fine print (`app/page.html`). To erase one address: `sudo -u www-traffic python3 /opt/www-traffic/forget.py <ip>`, then again with `--yes`.

## Attacker profiles

Clicking an attacker's IP opens a profile. Only IPs that are shown have one, and the API returns 404 for any other IP.
The worker looks up about one IP a second: new attackers first, then profiles older than 7 days, then failed ones after an hour.
Every lookup goes to a public registry or database. Nothing is ever sent to the attacker's own machine.

## Making a change

1. Edit the files under `app/`.
2. Run `./deploy.sh`. It backs up each changed file as `<name>.bak-<timestamp>`, copies the new
   files, runs the tests, restarts the service, and checks that the live page returns 200.
3. Commit.

For a risky change, back up the database first, for example:
`sudo systemctl stop www-traffic && sudo cp -p /opt/www-traffic/data/traffic.db /opt/www-traffic/data/traffic.db.bak-before-<change> && sudo systemctl start www-traffic`.

The `deploy/` files are copies only. If you change the live nginx or systemd config, copy the
change back here. After an nginx change, run `sudo nginx -t && sudo systemctl reload nginx`.

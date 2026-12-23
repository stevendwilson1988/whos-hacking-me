"""Tests for the "who's on" feed and the site's own background checks, against a throwaway database.

Run with: python3 /opt/www-traffic/test_connections.py
"""
import json
import re
import sys
import tempfile
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
ME, FRIEND, PHOTOS, CRAWLER, OWNER = "45.1.1.1", "45.1.1.2", "45.1.1.3", "45.1.1.4", "45.1.1.5"
SCANNER, ONCE, SSH = "45.2.2.1", "45.2.2.2", "45.2.2.3"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/156.0 Safari/537.36"


def load_app(db_path):
    source = (BASE / "app.py").read_text()
    source = re.sub(r"^DB_PATH = .*$", f"DB_PATH = Path({str(db_path)!r})", source, flags=re.M)
    source = re.sub(r"^GEO_PATH = .*$", "GEO_PATH = Path('/opt/www-traffic/dbip-city-lite.mmdb')", source, flags=re.M)
    source = re.sub(r"^threading\.Thread\(.*$", "", source, flags=re.M)
    sys.path.insert(0, str(BASE))
    module = types.ModuleType("connections_test_app")
    exec(compile(source, "app.py", "exec"), module.__dict__)
    return module


def line(minutes_ago, ip, path, status=200, agent=BROWSER, method="GET"):
    at = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return f'{ip} - - [{at.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {status} 0 "-" "{agent}" "none"\n'


def main():
    results = []

    def check(name, passed):
        results.append(bool(passed))
        print(("PASS " if passed else "FAIL ") + name)

    with tempfile.TemporaryDirectory() as tmp:
        app = load_app(Path(tmp) / "t.db")
        with app.connect() as db:
            app.store(db, [
                line(1500, FRIEND, "/snake/"),                       # yesterday: too old to count
                line(90, FRIEND, "/"), line(40, FRIEND, "/snake/"), line(2, FRIEND, "/"),
                line(30, PHOTOS, "/"), line(20, PHOTOS, "/family-photos/?mail=private"),
                line(1, ME, "/"), line(1, OWNER, "/"),
                line(3, CRAWLER, "/", agent="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
                *[line(3, SCANNER, p, 404) for p in ("/.env", "/.git/config", "/wp-login.php", "/config.json")],
                line(130, ONCE, "/.env", 404),
                # what the pages ask for by themselves
                line(1, FRIEND, "/family-photos/?check"), line(1, FRIEND, "/snake/?check", method="HEAD"),
                line(1, FRIEND, "/notices.txt"), line(1, FRIEND, "/notices.txt", 404),
            ])
            app.store_ssh(db, [
                f"{(datetime.now(timezone.utc) - timedelta(minutes=4)).isoformat()} host sshd[1]: Invalid user bob from {SSH} port 5\n",
                f"{datetime.now(timezone.utc).isoformat()} host sshd[1]: Accepted publickey for ubuntu from {OWNER} port 5 ssh2\n",
            ])
            stored = db.execute("SELECT COUNT(*) FROM visits WHERE path LIKE '%check' OR path = '/notices.txt'").fetchone()[0]
        check("the site's own background checks aren't logged as visits", stored == 0)

        client = app.app.test_client()
        url = "/whos-hacking-me/api/connections"
        mine = client.get(url, headers={"CF-Connecting-IP": ME}).get_json()
        check("one entry per person, not per page", mine["day"]["visitors"] == 2 == len(mine["visitors"]))
        check("newest first, with minutes ago", [v["minutes"] for v in mine["visitors"]] == [2, 20])
        check("each is at the machine they opened last", [v["machine"] for v in mine["visitors"]] == [0, 3])
        check("on now means the last 5 minutes", [v["on"] for v in mine["visitors"]] == [True, False] and mine["on"]["visitors"] == 1)
        check("the visitor asking isn't counted as someone else", mine["on"]["visitors"] == 1)
        app.connections_cache.clear()
        other = client.get(url).get_json()
        check("without their address everyone is counted", other["on"]["visitors"] == 2)
        check("a bad address header is ignored", client.get(url, headers={"CF-Connecting-IP": "x' OR 1"}).get_json() == other)
        check("one entry per attacker, web and SSH", mine["day"]["attackers"] == 3 and mine["on"]["attackers"] == 2)
        check("attempts fall in the right hours", mine["hours"][23] == 5 and mine["hours"][21] == 1 and sum(mine["hours"]) == 6)
        check("the day's attempts match the bays", mine["day"]["attempts"] == 6)
        chart = client.get("/whos-hacking-me/api/charts?window=24h").get_json()
        check("and match the 24-hour chart", chart["how"]["total"] == 6)
        raw = json.dumps(mine) + json.dumps(other)
        check("no addresses, paths or places in the feed",
              "45." not in raw and "/" not in raw and "private" not in raw and "Hidden" not in raw)
        check("entries hold nothing else", {k for v in other["visitors"] for k in v} == {"minutes", "on", "machine"}
              and {k for a in other["attackers"] for k in a} == {"minutes", "on"})

    print(f"{sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()

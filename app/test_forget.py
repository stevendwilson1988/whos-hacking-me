"""Tests for how long visitors are remembered, against a throwaway database.

Run with: python3 test_forget.py
"""
import re
import sys
import tempfile
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import forget  # noqa: E402

VISITOR, ONCE, ATTACKER, OWNER = "45.1.1.1", "45.1.1.2", "45.1.1.3", "45.1.1.4"


def load_app(db_path):
    source = (HERE / "app.py").read_text()
    source = re.sub(r"^BASE = .*$", f"BASE = Path({str(HERE)!r})", source, flags=re.M)
    source = re.sub(r"^DB_PATH = .*$", f"DB_PATH = Path({str(db_path)!r})", source, flags=re.M)
    source = re.sub(r"^GEO_PATH = .*$", "GEO_PATH = Path('/opt/www-traffic/dbip-city-lite.mmdb')", source, flags=re.M)
    source = re.sub(r"^threading\.Thread\(.*$", "", source, flags=re.M)
    module = types.ModuleType("forget_test_app")
    exec(compile(source, "app.py", "exec"), module.__dict__)
    return module


def main():
    results = []

    def check(name, passed):
        results.append(bool(passed))
        print(("PASS " if passed else "FAIL ") + name)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    with tempfile.TemporaryDirectory() as tmp:
        app = load_app(Path(tmp) / "t.db")

        def visit(ip, path, days):
            return ((now - timedelta(days=days)).isoformat(), ip, "Lyon, Rhone, France", path, 200 if path[1:2] in ("", "?") else 404,
                    "GET", "Mozilla/5.0", *app.labels(path, 200 if path[1:2] in ("", "?") else 404, ip, "GET", "Mozilla/5.0"), "")

        probes = ("/.env", "/.git/config", "/wp-login.php?x=1")
        with app.connect() as db:
            app.add_visits(db, [visit(VISITOR, "/?mail=me", 91), visit(VISITOR, "/", 100), visit(VISITOR, "/", 89),
                                visit(ONCE, "/.env", 200), visit(OWNER, "/", 400)]
                           + [visit(ATTACKER, p, d) for p in probes for d in (100, 370)])
            db.execute("INSERT INTO ssh_own_ips VALUES (?)", (OWNER,))
            app.update_listed(db)
            db.execute("INSERT INTO ip_intel (ip, checked_at) VALUES (?, '')", (ATTACKER,))
        client = app.app.test_client()
        api = "/whos-hacking-me/api/"

        def public():
            app.chart_cache.clear()
            chart = client.get(api + "charts?window=all").get_json()
            table = client.post(api + "visits", json={"counts": True, "limit": 1000}).get_json()
            return table["total"], chart["how"], chart["countries"], chart["categories"]

        before = public()
        with app.connect() as db:
            erased = app.forget_old(db, now)
            rows = [dict(r) for r in db.execute("SELECT * FROM visits ORDER BY id")]
        old, older, recent, once, own = rows[:5]
        check("erases exactly the visits past their limit", erased == 2 + 1 + 3)
        check("an old visit loses its IP, city, agent and query string",
              old["ip"].startswith("x-") and (old["location"], old["user_agent"], old["path"]) == ("France", "", "/"))
        check("one visitor's old visits share a stand-in", old["ip"] == older["ip"] != once["ip"])
        check("a visit inside the limit is untouched", recent["ip"] == VISITOR and recent["user_agent"] == "Mozilla/5.0")
        check("an IP that isn't shown publicly gets the short limit", once["ip"].startswith("x-"))
        check("the owner's visits stay marked as the owner's", own["ip"] == OWNER)
        attacks = [(r["ip"] == ATTACKER, r["ts"] > (now - timedelta(days=365)).isoformat()) for r in rows[5:]]
        check("a shown attacker is kept for a year", all(a == b for a, b in attacks) and len(attacks) == 6)
        check("totals and charts don't change", public() == before)
        raw = client.post(api + "visits", json={"limit": 1000}).text
        check("stand-ins are never shown", "x-" not in raw and "Hidden" in raw)
        with app.connect() as db:
            check("running it again changes nothing", app.forget_old(db, now) == 0)
            db.execute("DELETE FROM meta WHERE key = 'rules'")
            app.relabel(db)
            after = [dict(r) for r in db.execute("SELECT * FROM visits ORDER BY id")]
            listed = {r[0] for r in db.execute("SELECT ip FROM listed_ips")}
        check("relabelling leaves erased visits alone", after == rows and listed == {ATTACKER})
        with app.connect() as db:
            check("a removal request is only counted at first", forget.forget(db, ATTACKER, False) == 3
                  and db.execute("SELECT COUNT(*) FROM visits WHERE ip = ?", (ATTACKER,)).fetchone()[0] == 3)
            forget.forget(db, ATTACKER, True)
            left = [db.execute(f"SELECT COUNT(*) FROM {t} WHERE ip = ?", (ATTACKER,)).fetchone()[0]
                    for t in ("visits", "ip_intel", "listed_ips")]
        check("then everything about the address goes", left == [0, 0, 0])

    print(f"{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

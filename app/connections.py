"""Who's connected, for the cables on the home page and the drive bays on this one.

One entry per person and one per attacker over the last 24 hours, newest first. An entry says how many
minutes ago they were last here, whether that counts as "on now", and, for visitors, which machine they
were looking at. No IP address, location, page address or anything else about them leaves this file.
"""
from datetime import datetime, timedelta

ON_MINUTES = 5
HOURS = 24
MOST = 200          # entries listed; the counts always cover everyone
VISIT = "Site visit"
# The home page's numbers for each machine. 0 is the home page and anything else on the site.
# Attacks (1) and CVEs (2) never appear: nginx doesn't log their pages.
MACHINES = {"/family-photos": 3, "/snake": 4}


def machine(path):
    for prefix, number in MACHINES.items():
        if path.split("?")[0].rstrip("/").startswith(prefix):
            return number
    return 0


def snapshot(db, now):
    """Everyone from the last 24 hours, still keyed by IP. Never sent anywhere: see public()."""
    since, on_since = ((now - timedelta(**ago)).isoformat() for ago in ({"hours": HOURS}, {"minutes": ON_MINUTES}))
    others = "ts BETWEEN ? AND ? AND ip NOT IN (SELECT ip FROM ssh_own_ips)"   # never the owner
    until = now.isoformat()
    visitors, attackers = {}, {}
    for ip, ts, path in db.execute(
        f"SELECT ip, ts, path FROM visits WHERE hacking_me = 'No' AND category = ? AND status < 400 AND {others} "
        "ORDER BY ts, id", (VISIT, since, until)):
        visitors[ip] = {"ts": ts, "machine": machine(path)}
    hours = [0] * HOURS
    for ip, ts, age in db.execute(
        f"SELECT ip, ts, CAST((julianday(?) - julianday(ts)) * 24 AS INTEGER) FROM visits "
        f"WHERE hacking_me = 'Yes' AND {others} ORDER BY ts, id", (until, since, until)):
        attackers[ip] = {"ts": ts}
        hours[HOURS - 1 - min(max(age, 0), HOURS - 1)] += 1
    return {"now": now, "on_since": on_since, "visitors": visitors, "attackers": attackers, "hours": hours}


def public(snap, me=None):
    """What a visitor may see. `me` is their own address, left out because the page draws them itself."""
    def listed(people):
        rows = []
        for ip, seen in people.items():
            if ip == me:
                continue
            minutes = max(0, int((snap["now"] - datetime.fromisoformat(seen["ts"])).total_seconds() // 60))
            rows.append({"minutes": minutes, "on": seen["ts"] >= snap["on_since"],
                         **({"machine": seen["machine"]} if "machine" in seen else {})})
        return sorted(rows, key=lambda r: r["minutes"])

    visitors, attackers = listed(snap["visitors"]), listed(snap["attackers"])
    return {
        "visitors": visitors[:MOST], "attackers": attackers[:MOST], "hours": snap["hours"],
        "on": {"visitors": sum(v["on"] for v in visitors), "attackers": sum(a["on"] for a in attackers),
               "minutes": ON_MINUTES},
        "day": {"visitors": len(visitors), "attackers": len(attackers), "attempts": sum(snap["hours"])},
    }

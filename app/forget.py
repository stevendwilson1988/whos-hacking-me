"""Erase one IP address from the visitor log, for someone who asks.

    sudo -u www-traffic python3 /opt/www-traffic/forget.py 203.0.113.9         show what would go
    sudo -u www-traffic python3 /opt/www-traffic/forget.py 203.0.113.9 --yes   delete it

Deletes the address's visits and profile. A later visit from it is logged as usual, and nginx's own log
(kept 14 days) and the backups still have the old ones until they expire.
"""
import ipaddress
import sqlite3
import sys

DB = "/opt/www-traffic/data/traffic.db"


def forget(db, ip, really):
    """Returns how many visits the address has; deletes them and its profile if really."""
    count = db.execute("SELECT COUNT(*) FROM visits WHERE ip = ?", (ip,)).fetchone()[0]
    if really:
        for table in ("visits", "ip_intel", "listed_ips"):
            db.execute(f"DELETE FROM {table} WHERE ip = ?", (ip,))
    return count


if __name__ == "__main__":
    try:
        address = str(ipaddress.ip_address(sys.argv[1]))
    except (IndexError, ValueError):
        sys.exit(__doc__)
    yes = "--yes" in sys.argv[2:]
    with sqlite3.connect(DB, timeout=30) as conn:
        n = forget(conn, address, yes)
    print(f"{address}: {n} visits " + ("deleted" if yes else "would be deleted; add --yes to do it"))

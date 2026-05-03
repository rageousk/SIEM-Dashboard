"""
Retroactively marks all incidents from blocked IPs (before May 04, 2026) as:
  severity=informational, status=closed, assigned_to=SIEM-Proxy

Run from the backend/ directory:
  python scripts/mark_blocked_ip_incidents.py
"""
import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siem_app.app_factory import create_app
from siem_app.db import get_db

CUTOFF_DATE = "2026-05-04T00:00:00"

def run():
    app = create_app()
    with app.app_context():
        db = get_db()

        # Get all blocked IPs
        blocked_docs = list(db["threat_intel"].find({"status": "Blocked"}, {"_id": 1}))
        blocked_ips = [d["_id"] for d in blocked_docs]

        if not blocked_ips:
            print("No blocked IPs found in threat_intel collection.")
            return

        print(f"Found {len(blocked_ips)} blocked IPs: {blocked_ips[:10]}{'...' if len(blocked_ips) > 10 else ''}")

        # Update all open incidents from those IPs with timestamp < cutoff
        result = db["incidents"].update_many(
            {
                "$or": [
                    {"source_ip": {"$in": blocked_ips}},
                    {"dest_ip": {"$in": blocked_ips}},
                ],
                "timestamp": {"$lt": CUTOFF_DATE},
                "status": {"$ne": "closed"},
            },
            {
                "$set": {
                    "severity": "informational",
                    "status": "closed",
                    "assigned_to": "SIEM-Proxy",
                    "updated_at": datetime.utcnow().isoformat(),
                }
            },
        )

        print(f"Updated {result.modified_count} incidents → severity=informational, status=closed, assigned_to=SIEM-Proxy")
        print("Done.")

if __name__ == "__main__":
    run()

"""
rescore_severities.py
---------------------
Re-evaluates the `severity` field of every incident in MongoDB using the
updated scoring logic that factors in IP reputation.

Rules applied (same as scorer.py `calculate_severity`):
  - If source_ip OR dest_ip has reputation risk_score >= 90 → floor "high"
  - If source_ip OR dest_ip has reputation risk_score >= 75 → floor "medium"
  - If source_ip OR dest_ip has reputation risk_score >= 50 → floor "low"
  - The behavioral severity (from risk_score + threat_flags + label) is kept
    when it is higher than the IP floor.
  - Incidents already `status=closed` with `assigned_to=SIEM-Proxy` are
    left as "informational" (they were deliberately auto-closed by block action).

Usage:
    python scripts/rescore_severities.py              # live run
    python scripts/rescore_severities.py --dry-run    # preview only
"""

import os
import sys
import json
import argparse
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from siem_app.db import get_db

IP_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "ai-model", "data", "ip_reputation_db.json",
)
with open(IP_DB_PATH, "r") as f:
    IP_DB = json.load(f)

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
RANK_SEVERITY = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "informational"}

ATTACK_WEIGHTS = {
    "Beaconing": 15,
    "Data Exfiltration": 14,
    "Impossible Travel": 12,
    "Brute Force": 10,
    "Port Scan": 8,
    "After Hours": 6,
    "Normal": 0,
}


def behavioral_severity(risk_score, threat_flags, label) -> str:
    """Mirror of scorer.py calculate_severity (behavioral part only)."""
    rs = float(risk_score or 0)
    tf = int(threat_flags or 0)
    if rs > 75 or tf >= 3 or label == "Beaconing":
        return "critical"
    if rs > 50 or tf >= 2:
        return "high"
    if rs > 30 or tf >= 1:
        return "medium"
    return "low"


def ip_floor(source_ip, dest_ip) -> int:
    floor_rank = 0
    for ip in (source_ip, dest_ip):
        if ip:
            ip_risk = IP_DB.get(ip, {}).get("risk_score", 0)
            if ip_risk >= 90:
                floor_rank = max(floor_rank, SEVERITY_RANK["high"])
            elif ip_risk >= 75:
                floor_rank = max(floor_rank, SEVERITY_RANK["medium"])
            elif ip_risk >= 50:
                floor_rank = max(floor_rank, SEVERITY_RANK["low"])
    return floor_rank


def derive_severity(incident) -> str:
    # Auto-closed proxy incidents stay informational
    if (incident.get("status") == "closed"
            and incident.get("assigned_to") == "SIEM-Proxy"):
        return "informational"

    beh = behavioral_severity(
        incident.get("risk_score", 0),
        incident.get("threat_flags", 0),
        incident.get("label", "Normal"),
    )
    floor = ip_floor(incident.get("source_ip", ""), incident.get("dest_ip", ""))
    final_rank = max(SEVERITY_RANK.get(beh, 1), floor)
    return RANK_SEVERITY.get(final_rank, "low")


def main():
    parser = argparse.ArgumentParser(description="Re-score incident severities")
    parser.add_argument("--dry-run", action="store_true",
                        help="Print changes without writing to DB")
    args = parser.parse_args()

    db = get_db()
    incidents = list(db["incidents"].find(
        {},
        {"_id": 1, "severity": 1, "risk_score": 1, "threat_flags": 1,
         "label": 1, "source_ip": 1, "dest_ip": 1,
         "status": 1, "assigned_to": 1}
    ))

    print(f"Total incidents: {len(incidents)}")

    changes = []
    for inc in incidents:
        old_sev = inc.get("severity", "low")
        new_sev = derive_severity(inc)
        if old_sev != new_sev:
            changes.append((inc["_id"], old_sev, new_sev,
                            inc.get("source_ip", ""), inc.get("dest_ip", "")))

    print(f"Incidents needing severity update: {len(changes)}")

    # Summarise transitions
    transition_counter: Counter = Counter()
    for _, old, new, *_ in changes:
        transition_counter[f"{old} → {new}"] += 1
    print("\nSeverity transitions:")
    for transition, count in sorted(transition_counter.items(),
                                    key=lambda x: -x[1]):
        print(f"  {transition:40s}  {count:5d}")

    if args.dry_run:
        print("\n[DRY RUN] No changes written.")
        # Print a few examples
        print("\nSample changes (first 20):")
        for oid, old, new, src, dst in changes[:20]:
            src_risk = IP_DB.get(src, {}).get("risk_score", "-")
            dst_risk = IP_DB.get(dst, {}).get("risk_score", "-")
            print(f"  {str(oid):28s}  {old:15s} → {new:10s}  "
                  f"src_ip={src}(risk={src_risk})  dst_ip={dst}(risk={dst_risk})")
        return

    # Apply updates in batches
    from pymongo import UpdateOne
    ops = [
        UpdateOne({"_id": oid}, {"$set": {"severity": new_sev}})
        for oid, _, new_sev, *_ in changes
    ]
    if ops:
        result = db["incidents"].bulk_write(ops, ordered=False)
        print(f"\nUpdated {result.modified_count} incidents.")
    else:
        print("\nNo updates needed.")

    # Print final distribution
    final_sev = Counter(i.get("severity", "low")
                        for i in db["incidents"].find({}, {"severity": 1}))
    print("\nFinal severity distribution:")
    for sev in ["critical", "high", "medium", "low", "informational"]:
        print(f"  {sev:15s}: {final_sev.get(sev, 0):5d}")


if __name__ == "__main__":
    main()

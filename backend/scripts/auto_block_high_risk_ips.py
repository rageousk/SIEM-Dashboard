"""
Auto-block all high-risk IPs from ip_reputation_db.json.

Rules:
  RS >= 95  → C2 Server / Beaconing          (T1071 - Application Layer Protocol)
  RS >= 90  → Credential Attack / Brute Force (T1110 - Brute Force)
  RS >= 85  → Data Exfiltration / Data Theft  (T1041 - Exfiltration Over C2 Channel)
  RS >= 75  → Reconnaissance / Port Scan      (T1046 - Network Service Discovery)

For every blocked IP:
  - Set status=Blocked in threat_intel with reason, MITRE reference, blocked_by=SIEM-AutoBlock
  - Set all linked incidents: severity=informational, status=closed, assigned_to=SIEM-Proxy

Run from the backend/ directory:
  python scripts/auto_block_high_risk_ips.py [--dry-run] [--min-risk 75]
"""

import sys
import os
import json
import argparse
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siem_app.app_factory import create_app
from siem_app.db import get_db

JSON_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "ai-model", "data", "ip_reputation_db.json",
)

# Human-readable block reasons per category
BLOCK_REASONS = {
    "Beaconing": (
        "MITRE T1071 – Application Layer Protocol: C2 beacon traffic detected. "
        "Risk score {rs}/100. Auto-blocked by SIEM-AutoBlock."
    ),
    "Brute Force": (
        "MITRE T1110 – Brute Force: Credential stuffing / password spray activity. "
        "Risk score {rs}/100. Auto-blocked by SIEM-AutoBlock."
    ),
    "Data Exfiltration": (
        "MITRE T1041 – Exfiltration Over C2 Channel: Destination for unauthorized data transfers. "
        "Risk score {rs}/100. Auto-blocked by SIEM-AutoBlock."
    ),
    "Reconnaissance": (
        "MITRE T1046 – Network Service Discovery: Active port scanning / recon activity. "
        "Risk score {rs}/100. Auto-blocked by SIEM-AutoBlock."
    ),
}

DEFAULT_REASON = (
    "High risk score {rs}/100 – {threat_type}. Auto-blocked by SIEM-AutoBlock."
)


def build_reason(entry: dict) -> str:
    category = entry.get("category", "")
    template = BLOCK_REASONS.get(category, DEFAULT_REASON)
    return template.format(
        rs=entry.get("risk_score", "?"),
        threat_type=entry.get("threat_type", "Unknown"),
    )


def run(min_risk: int = 75, dry_run: bool = False):
    with open(JSON_PATH, "r", encoding="utf-8") as f:
        ip_db = json.load(f)

    # Identify IPs to block
    to_block = {
        ip: entry
        for ip, entry in ip_db.items()
        if entry.get("risk_score", 0) >= min_risk
    }

    # Group for summary
    from collections import Counter
    category_counts: Counter = Counter()
    for entry in to_block.values():
        category_counts[entry.get("category", "Unknown")] += 1

    print(f"\n{'[DRY RUN] ' if dry_run else ''}Auto-block high-risk IPs (risk_score >= {min_risk})")
    print(f"  Total IPs to block: {len(to_block)}")
    for cat, count in sorted(category_counts.items(), key=lambda x: -x[1]):
        print(f"    {cat}: {count} IPs")
    print()

    if dry_run:
        for ip, entry in sorted(to_block.items(), key=lambda x: -x[1].get("risk_score", 0)):
            mitre = entry.get("mitre_attack") or {}
            print(
                f"  WOULD BLOCK  {ip:20s}  RS={entry['risk_score']:3d}  "
                f"[{entry.get('category','?'):20s}]  "
                f"{mitre.get('technique_id','N/A'):8s}  "
                f"{entry.get('isp','N/A')}"
            )
        print("\nRe-run without --dry-run to apply.")
        return

    app = create_app()
    with app.app_context():
        db = get_db()
        threat_col = db["threat_intel"]
        incidents_col = db["incidents"]

        blocked_count = 0
        incidents_closed = 0
        now = datetime.utcnow().isoformat()

        for ip, entry in to_block.items():
            mitre = entry.get("mitre_attack") or {}
            reason = build_reason(entry)

            # Upsert into threat_intel — preserve existing fields, set status=Blocked
            threat_col.update_one(
                {"_id": ip},
                {
                    "$set": {
                        "_id": ip,
                        "ip": ip,
                        "location": entry.get("location"),
                        "isp": entry.get("isp"),
                        "risk_score": entry.get("risk_score"),
                        "threat_type": entry.get("threat_type"),
                        "description": entry.get("description"),
                        "category": entry.get("category"),
                        "mitre_attack": mitre,
                        "last_seen": entry.get("last_seen"),
                        "is_internal": entry.get("is_internal", False),
                        "status": "Blocked",
                        "blocked_at": now,
                        "blocked_by": "SIEM-AutoBlock",
                        "blocked_reason": reason,
                        "auto_blocked": True,
                    }
                },
                upsert=True,
            )
            blocked_count += 1

            # Close all open incidents linked to this IP
            result = incidents_col.update_many(
                {
                    "$or": [{"source_ip": ip}, {"dest_ip": ip}],
                    "status": {"$ne": "closed"},
                },
                {
                    "$set": {
                        "severity": "informational",
                        "status": "closed",
                        "assigned_to": "AI_SIEM_PROXY",
                        "resolved_by": "AI_SIEM_PROXY",
                        "resolution": f"Auto-closed: {reason}",
                        "comment": f"Automatically closed by AI_SIEM_PROXY. Blocked IP detected. {reason}",
                        "classification": "Informational, expected activity - Confirmed activity",
                        "updated_at": now,
                        "auto_closed_reason": reason,
                    }
                },
            )
            incidents_closed += result.modified_count

        print(f"  Blocked {blocked_count} IPs in threat_intel collection.")
        print(f"  Auto-closed {incidents_closed} linked incidents → severity=informational, assigned_to=SIEM-Proxy")

        # Print breakdown of what was blocked
        print("\n  Breakdown by category:")
        for cat, count in sorted(category_counts.items(), key=lambda x: -x[1]):
            sample = next(
                (e for e in to_block.values() if e.get("category") == cat), {}
            )
            mitre = sample.get("mitre_attack") or {}
            print(
                f"    {cat:25s}  {count:3d} IPs  "
                f"MITRE {mitre.get('technique_id','N/A'):8s}  "
                f"{mitre.get('tactic','N/A')}"
            )
        print("\nDone.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Auto-block high-risk IPs from ip_reputation_db.json")
    parser.add_argument("--dry-run", action="store_true", help="Preview without making changes")
    parser.add_argument("--min-risk", type=int, default=75, help="Minimum risk score to block (default: 75)")
    args = parser.parse_args()
    run(min_risk=args.min_risk, dry_run=args.dry_run)

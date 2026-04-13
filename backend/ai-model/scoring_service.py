"""
Log Generator & Testing Utility for SIEM Dashboard
Generates synthetic network logs and tests scoring without running a Flask server.

Usage:
  python scoring_service.py                    # Generate 10 sample logs
  python scoring_service.py --count 50         # Generate 50 logs
  python scoring_service.py --test             # Test scoring on sample logs
"""

import sys
import os
import json
import random
import argparse
from datetime import datetime, timedelta

# Add parent directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from siem_app.scorer import score_log


# Sample data for realistic log generation
USERS = [
    "alice.johnson", "bob.smith", "charlie.brown", "diana.prince", "eve.wilson",
    "frank.castle", "grace.hopper", "henry.ford", "iris.west", "james.bond"
]

ROLES = ["Admin", "Analyst", "Teller", "Manager", "Developer", "User"]

PRIVILEGES = ["Critical", "High", "Medium", "Low"]

DESTINATIONS = [
    "10.0.1.5", "10.0.2.10", "185.220.101.45", "198.130.0.177",
    "169.116.123.109", "162.125.18.133", "8.8.8.8", "1.1.1.1"
]

SOURCES = [
    "192.168.1.100", "192.168.1.150", "192.168.1.200", "192.168.1.50",
    "10.10.10.1", "10.20.20.5", "172.16.0.1"
]

ATTACK_TYPES = [
    "Brute Force", "Port Scan", "Data Exfiltration", "Impossible Travel",
    "Beaconing", "After Hours", "Normal"
]


def generate_log(override=None):
    """Generate a synthetic network log."""
    base = {
        "failed_login_count_1min": random.randint(0, 30),
        "bytes_out_sum_10min": random.randint(0, 1000),
        "connection_count_1min": random.randint(0, 50),
        "travel_speed_mph": random.randint(0, 600),
        "hour_of_day": random.randint(0, 23),
        "is_weekend": random.choice([True, False]),
        "user": random.choice(USERS),
        "role": random.choice(ROLES),
        "privilege": random.choice(PRIVILEGES),
        "source_ip": random.choice(SOURCES),
        "dest_ip": random.choice(DESTINATIONS),
        "label": random.choice(ATTACK_TYPES),
        "threat_flags": random.randint(0, 4),
        "timestamp": (datetime.now() - timedelta(hours=random.randint(0, 24))).isoformat()
    }
    
    if override:
        base.update(override)
    
    return base


def generate_logs(count=10):
    """Generate multiple logs."""
    return [generate_log() for _ in range(count)]


def test_scoring(num_logs=5):
    """
    Test the scoring module on synthetic logs.
    
    This demonstrates:
    - Log generation
    - Score calculation
    - Risk/severity rankings
    """
    print(f"\n{'='*70}")
    print("SIEM Log Generator & Scorer Test")
    print(f"{'='*70}\n")
    
    logs = generate_logs(num_logs)
    scored = []
    
    for i, log in enumerate(logs, 1):
        print(f"Log {i}:")
        print(f"  User: {log['user']} ({log['role']}, {log['privilege']})")
        print(f"  Attack: {log['label']}")
        print(f"  Failed Logins: {log['failed_login_count_1min']} | "
              f"Data Out: {log['bytes_out_sum_10min']}MB | "
              f"Connections: {log['connection_count_1min']}")
        
        # Score the log
        score = score_log(log)
        scored.append((log, score))
        
        print(f"  Score Results:")
        print(f"    - Anomaly: {score['anomaly_score']}/100 "
              f"(pred: {'Anomaly' if score['anomaly_prediction'] == -1 else 'Normal'})")
        print(f"    - Risk: {score['risk_score']}/100")
        print(f"    - Priority: {score['priority_score']}/100")
        print(f"    - Severity: {score['severity'].upper()}")
        print()
    
    # Show top priority incidents
    print(f"\n{'='*70}")
    print("Top Priority Incidents (Investigate First):")
    print(f"{'='*70}\n")
    
    sorted_by_priority = sorted(scored, key=lambda x: x[1]['priority_score'], reverse=True)
    for rank, (log, score) in enumerate(sorted_by_priority[:3], 1):
        print(f"{rank}. {log['user']} - {log['label']} "
              f"[Priority: {score['priority_score']}, Severity: {score['severity']}]")


def main():
    parser = argparse.ArgumentParser(
        description="SIEM Log Generator & Scorer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  python scoring_service.py                    # Generate 10 logs
  python scoring_service.py --count 50         # Generate 50 logs
  python scoring_service.py --test             # Test scoring
  python scoring_service.py --test --count 20  # Test with 20 logs
        """
    )
    parser.add_argument('--count', type=int, default=10, help='Number of logs to generate')
    parser.add_argument('--test', action='store_true', help='Run scoring test mode')
    parser.add_argument('--output', type=str, help='Save logs to JSON file')
    
    args = parser.parse_args()
    
    if args.test:
        test_scoring(args.count)
    else:
        logs = generate_logs(args.count)
        
        print(f"\nGenerated {len(logs)} sample logs:\n")
        print(json.dumps(logs, indent=2, default=str))
        
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(logs, f, indent=2, default=str)
            print(f"\n✓ Saved to {args.output}")


if __name__ == '__main__':
    main()



"""
Redistributes incident timestamps in MongoDB so they are spread
randomly between April 1, 2026 and May 4, 2026 00:59:59.

Run from the backend/ directory:
    python scripts/redistribute_dates.py
"""
import os
import sys
import random
from datetime import datetime, timedelta

# Load .env from the backend directory
from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.env'))

from pymongo import MongoClient

def redistribute_dates():
    mongo_uri = os.environ.get("MONGO_URI") or os.environ.get("MONGODB_URI")
    db_name   = os.environ.get("DB_NAME")

    if not mongo_uri or not db_name:
        print("ERROR: MONGO_URI and DB_NAME must be set in .env")
        sys.exit(1)

    client = MongoClient(mongo_uri)
    db = client[db_name]
    collection = db["incidents"]

    incidents = list(collection.find({}, {"_id": 1}))
    total = len(incidents)

    if total == 0:
        print("No incidents found.")
        return

    start = datetime(2026, 4, 1, 0, 0, 0)
    end   = datetime(2026, 5, 4, 0, 59, 59)
    total_seconds = (end - start).total_seconds()

    print(f"Redistributing {total} incidents across {start} → {end} ...")

    for i, inc in enumerate(incidents):
        rand_secs = random.uniform(0, total_seconds)
        new_ts = start + timedelta(seconds=rand_secs)
        # updated_at: 0–4 hours after timestamp, strictly capped at end
        max_offset = min(4 * 3600, (end - new_ts).total_seconds())
        update_offset = random.uniform(0, max_offset) if max_offset > 0 else 0
        updated_ts = min(new_ts + timedelta(seconds=update_offset), end)
        collection.update_one(
            {"_id": inc["_id"]},
            {"$set": {
                "timestamp":  new_ts.strftime("%Y-%m-%dT%H:%M:%S"),
                "created_at": new_ts.strftime("%Y-%m-%dT%H:%M:%S"),
                "updated_at": updated_ts.strftime("%Y-%m-%dT%H:%M:%S"),
            }}
        )
        if (i + 1) % 100 == 0 or (i + 1) == total:
            print(f"  Updated {i + 1}/{total}", end="\r")

    print(f"\nDone! {total} incidents updated.")
    client.close()

if __name__ == "__main__":
    redistribute_dates()

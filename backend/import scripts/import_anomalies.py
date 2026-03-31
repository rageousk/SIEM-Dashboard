import os
import csv
from pymongo import MongoClient

CSV_PATH = os.path.join(
    os.path.dirname(__file__),
    "ai-model",
    "data",
    "anomaly_scores.csv",
)

def main():
    uri = os.environ.get("MONGODB_URI")
    if not uri:
        raise RuntimeError("Set MONGODB_URI env var to your Atlas connection string")

    client = MongoClient(uri)

    # Use your 'siem_dashboard' database and 'incidents' collection
    db = client["siem_Dashboard"]
    collection = db["incidents"]

    with open(CSV_PATH, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        docs = []

        for row in reader:
            # Optional: convert numeric fields from strings to numbers
            for field in [
                "failed_login_count_1min",
                "bytes_out_sum_10min",
                "connection_count_1min",
                "travel_speed_mph",
                "hour_of_day",
                "anomaly_score_raw",
                "anomaly_score",
                "risk_score",
                "priority_score",
            ]:
                if row.get(field) not in (None, ""):
                    row[field] = float(row[field])

            for field in [
                "flag_brute_force",
                "flag_impossible_travel",
                "flag_data_exfiltration",
                "flag_port_scan",
                "flag_after_hours",
                "threat_flags",
                "ground_truth",
                "prediction_binary",
            ]:
                if row.get(field) not in (None, ""):
                    row[field] = int(row[field])

            docs.append(row)

    if not docs:
        print("No rows found in CSV.")
        return

    result = collection.insert_many(docs)
    print(f"Inserted {len(result.inserted_ids)} documents into incidents collection.")

if __name__ == "__main__":
    main()
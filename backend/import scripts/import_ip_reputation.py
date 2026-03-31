import os
import json
from pymongo import MongoClient

JSON_PATH = os.path.join(
    os.path.dirname(__file__),
    "ai-model",
    "data",
    "ip_reputation_db.json",
)


def main():
    uri = os.environ.get("MONGODB_URI")
    if not uri:
        raise RuntimeError("Set MONGODB_URI env var to your Atlas connection string")

    client = MongoClient(uri)

    # Use your 'siem_Dashboard' database and 'threat_intel' collection
    db = client["siem_Dashboard"]
    collection = db["threat_intel"]

    with open(JSON_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    # data is a dict keyed by IP -> store each value as a document
    docs = []
    for ip, doc in data.items():
        # use the IP as the primary key (_id) and also keep it as a field
        doc["_id"] = ip
        doc["ip"] = ip
        docs.append(doc)

    if not docs:
        print("No documents to insert.")
        return

    result = collection.insert_many(docs)
    print(f"Inserted {len(result.inserted_ids)} documents into threat_intel collection.")


if __name__ == "__main__":
    main()

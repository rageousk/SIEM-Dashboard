import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siem_app.app_factory import create_app
from siem_app.db import get_db

JSON_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "ai-model", "data", "ip_reputation_db.json")

with open(JSON_PATH) as f:
    ip_db = json.load(f)

print(f"Total IPs in JSON file: {len(ip_db)}")

app = create_app()
with app.app_context():
    db = get_db()
    mongo_count = db["threat_intel"].count_documents({})
    print(f"Total IPs in MongoDB: {mongo_count}")

    # Get all _ids from MongoDB in one shot
    mongo_ids = set(doc["_id"] for doc in db["threat_intel"].find({}, {"_id": 1}))
    json_ids = set(ip_db.keys())

    missing = json_ids - mongo_ids
    print(f"IPs in JSON but NOT in MongoDB: {len(missing)}")

    # Check specific IP
    test_ip = "210.233.172.184"
    print(f"  '{test_ip}' in JSON: {test_ip in ip_db}")
    print(f"  '{test_ip}' in MongoDB: {test_ip in mongo_ids}")
    if test_ip in ip_db:
        print(f"  JSON entry: risk={ip_db[test_ip].get('risk_score')} category={ip_db[test_ip].get('category')}")

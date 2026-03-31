import os

from pymongo import MongoClient

_mongo_client = None
_db = None


def get_db():
    """Lazily connect to MongoDB using env vars."""
    global _mongo_client, _db

    if _db is not None:
        return _db

    mongo_uri = os.environ.get("MONGO_URI") or os.environ.get("MONGODB_URI")
    if not mongo_uri:
        raise RuntimeError("Missing MONGO_URI (or MONGODB_URI) env var for MongoDB")

    db_name = os.environ.get("DB_NAME")
    if not db_name:
        raise RuntimeError("Missing DB_NAME env var for MongoDB")

    _mongo_client = MongoClient(mongo_uri)
    _db = _mongo_client[db_name]
    return _db


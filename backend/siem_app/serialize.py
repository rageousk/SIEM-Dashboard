from bson import ObjectId


def serialize_mongo_value(value):
    """Convert MongoDB values to JSON-serializable types."""
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, dict):
        return {k: serialize_mongo_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [serialize_mongo_value(v) for v in value]
    return value


def serialize_mongo_doc(doc):
    """Serialize a MongoDB document (including ObjectId)."""
    if doc is None:
        return None
    return serialize_mongo_value(doc)


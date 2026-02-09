from elasticsearch import Elasticsearch
from config import ELASTIC_HOST, INDEX_NAME

es = Elasticsearch(ELASTIC_HOST)

def index_log(log_data):
    return es.index(index=INDEX_NAME, document=log_data)

def search_logs(query_body):
    return es.search(index=INDEX_NAME, body=query_body)
